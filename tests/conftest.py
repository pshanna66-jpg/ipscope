import os
import sys
import threading
import time
from pathlib import Path

import pytest

# 화면 시험의 가짜 서버(tests/fake_verdict.js)가 진짜 verdict.py 를 돌릴 때 쓰는 파이썬.
os.environ["IPSCOPE_TEST_PYTHON"] = sys.executable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
import config  # noqa: E402

TEST_PORT = 18765
TEST_TOKEN = "test-token-0123456789"
BASE_URL = f"http://127.0.0.1:{TEST_PORT}"

# "곧 일어나야 하는 일"을 기다리는 상한(초). 정상일 때는 수 밀리초 만에 끝나므로 길게 잡아도
# 테스트가 느려지지 않는다. PC가 바쁠 때 헛되이 실패하지 않게 넉넉히 둔다.
WAIT = 20.0


def wait_until(predicate, timeout=WAIT):
    """predicate 가 참이 될 때까지 기다린다. 시계는 벽시계 보정에 영향받지 않는 monotonic 을 쓴다."""
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "greeting_server: 서버가 먼저 보내는 인사말을 받는 테스트 (배너 대기 시간을 줄이지 않는다)"
    )


def _app_threads():
    return [thread for thread in threading.enumerate() if thread.name.startswith("ipscope-")]


@pytest.fixture(autouse=True)
def no_leftover_scan_threads():
    """테스트가 띄운 스캔 스레드가 다음 테스트까지 살아남지 않게 한다.

    스캔은 백그라운드 스레드에서 돌고, 끝나면 조회 기록(전역 로거)에 scan_end 를 남긴다.
    스레드가 남은 채 다음 테스트가 시작되면 그 줄이 다음 테스트의 로그 파일에 섞여 들어간다.
    """
    yield
    deadline = time.monotonic() + WAIT
    for thread in _app_threads():
        thread.join(timeout=max(0.0, deadline - time.monotonic()))
    stuck = sorted(thread.name for thread in _app_threads() if thread.is_alive())
    assert not stuck, f"테스트가 끝났는데 스캔 스레드가 남아 있음: {stuck}"


@pytest.fixture()
def log_file(tmp_path):
    return tmp_path / "ipscope.log"


@pytest.fixture()
def scan_manager():
    """기본값: 어떤 포트도 실제로 두드리지 않는 가짜 프로브. 스캔 테스트에서 덮어쓴다."""
    import audit
    from scanner import portscan

    return portscan.ScanManager(probe=lambda ip, port, timeout: None, on_finish=audit.scan_end)


@pytest.fixture()
def bulk_manager():
    """기본값: 엔진이 없는 대량 스캔 관리자 — 어떤 테스트도 실수로 실제 스캔을 띄우지 못한다. 대량 스캔 테스트에서 덮어쓴다."""
    from scanner import bulkscan

    return bulkscan.BulkManager(engine=None)


@pytest.fixture()
def app(log_file, scan_manager, bulk_manager, tmp_path):
    application = create_app(
        keys_file=str(tmp_path / "keys.json"),  # 실제 keys.json 은 읽지도 쓰지도 않는다
        port=TEST_PORT,
        token=TEST_TOKEN,
        log_file=str(log_file),
        scan_manager=scan_manager,
        bulk_manager=bulk_manager,
        use_cache=False,  # 캐시 테스트(test_cache.py)만 임시 파일로 켠다. 실제 cache.sqlite 는 건드리지 않는다
    )

    # 본문이 있는 요청과 DELETE를 시험하기 위한 테스트 전용 경로.
    @application.route("/api/echo", methods=["POST", "DELETE"])
    def echo():
        return {"ok": True}

    return application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def call(client):
    """보안 검사를 통과하는 기본값으로 요청을 보내고, 인자로 하나씩 깨뜨려 본다."""

    def _call(method, path, host=BASE_URL, token=TEST_TOKEN, origin=None, headers=None, **kwargs):
        merged = dict(headers or {})
        if token is not None:
            merged[config.TOKEN_HEADER] = token
        if origin is not None:
            merged["Origin"] = origin
        return client.open(path, method=method, base_url=host, headers=merged, **kwargs)

    return _call


class FakeResponse:
    """requests.Response 흉내. body 가 NOT_JSON 이면 json() 이 실패한다."""

    NOT_JSON = object()

    def __init__(self, status_code=200, body=None, headers=None, url=""):
        self.status_code = status_code
        self._body = {} if body is None else body
        self.headers = headers or {}
        self.url = url

    def json(self):
        if self._body is FakeResponse.NOT_JSON:
            raise ValueError("not json")
        return self._body


class FakeHttp:
    """sources.base 의 requests.get 을 대신한다. 등록하지 않은 URL로 나가면 테스트가 실패한다."""

    def __init__(self):
        self.routes = {}
        self.calls = []

    def add(self, url_prefix, response):
        """response: FakeResponse, 예외 인스턴스, 또는 (url, kwargs) 를 받는 함수."""
        self.routes[url_prefix] = response

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if isinstance(response, BaseException):
                    raise response
                if callable(response):
                    return response(url, kwargs)
                if not response.url:
                    response.url = url
                return response
        raise AssertionError(f"테스트에서 예상하지 않은 외부 요청: {url}")

    @property
    def urls(self):
        return [url for url, _ in self.calls]


@pytest.fixture(autouse=True)
def http(monkeypatch, tmp_path):
    """모든 테스트에서 실제 외부 호출을 막고, ip-api 한도 상태를 초기화한다."""
    from sources import base, dnsbl, ipapi

    def no_dns(name, resolver, timeout, port=53):
        raise AssertionError(f"테스트에서 예상하지 않은 DNS 질의: {name}")

    monkeypatch.setattr(dnsbl, "_query", no_dns)
    monkeypatch.setattr(dnsbl, "_resolvers", lambda: ["192.0.2.53"])
    monkeypatch.setattr(config, "ENABLE_DNSBL", True)
    # 요청 한도는 test_batch.py 에서만 켠다. 테스트끼리 호출 횟수가 섞이지 않게 매번 새로 만든다.
    import ratelimit
    import sources as sources_module

    monkeypatch.setattr(sources_module, "limiter", ratelimit.RateLimiter({}))
    # 실제 .env 의 키가 테스트에 섞이지 않게 비운다. 키가 필요한 테스트는 가짜 값을 넣는다.
    monkeypatch.setattr(config, "API_KEYS", {"virustotal": "", "abuseipdb": "", "greynoise": ""})
    # 화면에서 넣는 키 파일도 실제 keys.json 대신 임시 파일을 쓴다.
    monkeypatch.setattr(config, "KEYS_FILE", str(tmp_path / "keys.json"))
    from sources import abuseipdb, virustotal

    virustotal.backoff.reset()
    abuseipdb.backoff.reset()
    fake = FakeHttp()
    monkeypatch.setattr(base.requests, "get", fake.get)
    monkeypatch.setattr(ipapi, "_blocked_until", 0.0)
    monkeypatch.setattr(config, "ENABLE_IPAPI", True)
    return fake
