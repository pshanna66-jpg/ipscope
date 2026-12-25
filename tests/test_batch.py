"""다중 IP 일괄 조회 (스펙 10장 4단계): 소스별 요청 한도와 화면 지원.

일괄 조회는 화면이 IP를 하나씩 기존 /api/source/<name> 로 조회한다(패시브 전용).
요청 한도는 서버가 세므로, 여기서는 서버가 한도를 넘는 외부 호출을 내보내지 않는지를 본다.
"""
import pytest
import requests

import cache as cache_module
import config
import ratelimit
import sources
from conftest import ROOT, FakeResponse
from test_sources import ARIN_BODY, INTERNETDB, IPAPI, IPAPI_BODY, RDAP


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def limits(monkeypatch, clock):
    """실제 설정값으로 요청 한도를 켠다 (conftest 는 기본으로 꺼 둔다)."""
    limiter = ratelimit.RateLimiter(config.RATE_LIMITS, clock=clock)
    monkeypatch.setattr(sources, "limiter", limiter)
    return limiter


def public_ips(count):
    return [f"8.8.{index // 250}.{index % 250 + 1}" for index in range(count)]


class TestRateLimiter:
    def test_allows_up_to_limit_then_reports_wait(self, clock):
        limiter = ratelimit.RateLimiter({"x": (3, 10)}, clock=clock)
        assert [limiter.acquire("x") for _ in range(3)] == [0, 0, 0]
        assert limiter.acquire("x") == 10
        clock.now += 4
        assert limiter.acquire("x") == 6

    def test_window_slides(self, clock):
        limiter = ratelimit.RateLimiter({"x": (2, 10)}, clock=clock)
        limiter.acquire("x")
        clock.now += 6
        limiter.acquire("x")
        clock.now += 4  # 첫 호출이 창 밖으로 나갔다
        assert limiter.acquire("x") == 0
        assert limiter.acquire("x") == 6

    def test_refused_calls_are_not_counted(self, clock):
        limiter = ratelimit.RateLimiter({"x": (1, 10)}, clock=clock)
        limiter.acquire("x")
        for _ in range(50):
            assert limiter.acquire("x") > 0
        clock.now += 10
        assert limiter.acquire("x") == 0

    def test_sources_are_independent_and_unknown_is_unlimited(self, clock):
        limiter = ratelimit.RateLimiter({"a": (1, 10), "b": (1, 10)}, clock=clock)
        assert limiter.acquire("a") == 0 and limiter.acquire("b") == 0
        assert limiter.acquire("a") > 0
        assert all(limiter.acquire("other") == 0 for _ in range(100))

    def test_wait_is_at_least_one_second(self, clock):
        limiter = ratelimit.RateLimiter({"x": (1, 10)}, clock=clock)
        limiter.acquire("x")
        clock.now += 9.99
        assert limiter.acquire("x") == 1


class TestConfiguredLimits:
    def test_limits_stay_under_published_ones(self):
        count, period = config.RATE_LIMITS["ipapi"]
        assert period == 60 and count < 45  # ip-api: 분당 45회
        count, period = config.RATE_LIMITS["rdap"]
        assert period == 10 and count < 10  # rdap.org: 10초에 10회
        assert set(config.RATE_LIMITS) == set(sources.REGISTRY)  # 모든 소스에 한도가 있다

    def test_default_limiter_uses_config(self):
        import importlib

        assert importlib.import_module("sources").__dict__["ratelimit"].RateLimiter is ratelimit.RateLimiter
        assert ratelimit.RateLimiter(config.RATE_LIMITS).limits == config.RATE_LIMITS


class TestRunHonoursLimits:
    def test_many_ips_never_exceed_the_rdap_limit(self, limits, http, clock):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        count, period = config.RATE_LIMITS["rdap"]
        results = [sources.run("rdap", ip) for ip in public_ips(30)]
        assert len(http.calls) == count  # 한도까지만 실제로 나갔다
        assert [result["ok"] for result in results] == [True] * count + [False] * (30 - count)
        blocked = results[count]
        assert blocked["retry_after"] == period
        assert "요청 한도" in blocked["error"] and blocked["cached"] is False
        assert (blocked["source"], blocked["ip_class"], blocked["origin"]) == ("rdap", "public", "passive")

    def test_waiting_retry_after_lets_the_next_one_through(self, limits, http, clock):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        ips = public_ips(20)
        done, attempts = 0, 0
        # 화면이 하는 일: 막히면 retry_after 만큼 기다렸다가 같은 IP를 다시 시도한다.
        for ip in ips:
            while True:
                attempts += 1
                result = sources.run("rdap", ip)
                if result.get("retry_after"):
                    clock.now += result["retry_after"]
                    continue
                assert result["ok"] is True
                done += 1
                break
        assert done == 20 and len(http.calls) == 20
        assert attempts > 20
        assert clock.now - 1000.0 >= 20  # 20개를 10초당 8개 속도로

    def test_ipapi_stays_under_45_per_minute(self, limits, http, clock):
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY, headers={"X-Rl": "30", "X-Ttl": "60"}))
        for ip in public_ips(50):
            sources.run("ipapi", ip)
            clock.now += 0.5  # 25초 동안 50개
        assert len(http.calls) == config.RATE_LIMITS["ipapi"][0] < 45

    def test_cache_hits_do_not_use_the_limit(self, limits, http, tmp_path):
        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        for _ in range(100):
            assert sources.run("internetdb", "8.8.8.8", cache=store)["ok"] is True
        assert len(http.calls) == 1

    def test_rate_limited_result_is_not_cached_and_keeps_old_snapshot(self, limits, http, tmp_path):
        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        for ip in public_ips(config.RATE_LIMITS["rdap"][0]):
            sources.run("rdap", ip, cache=store)
        first = public_ips(1)[0]
        blocked = sources.run("rdap", first, cache=store, refresh=True)
        assert blocked["ok"] is False and blocked["retry_after"] > 0
        assert len(store.history(first, "rdap")) == 1
        assert sources.run("rdap", first, cache=store)["cached"] is True

    def test_private_reserved_and_disabled_do_not_use_the_limit(self, limits, http, monkeypatch):
        for _ in range(100):
            sources.run("rdap", "192.168.0.1")
            sources.run("rdap", "127.0.0.1")
        monkeypatch.setattr(config, "ENABLE_IPAPI", False)
        for _ in range(100):
            assert sources.run("ipapi", "8.8.8.8")["skipped"] == "disabled"
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        assert sources.run("rdap", "8.8.8.8")["ok"] is True

    def test_one_source_at_its_limit_does_not_block_others(self, limits, http):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        for ip in public_ips(config.RATE_LIMITS["rdap"][0] + 1):
            last = sources.run("rdap", ip)
        assert last["ok"] is False
        assert sources.run("internetdb", "8.8.8.8")["ok"] is True


class TestUpstreamRateLimitSignals:
    """소스가 직접 "한도 초과"를 알려 온 경우에도 retry_after 를 붙여 화면이 기다렸다 다시 시도하게 한다."""

    def test_429_carries_retry_after(self, http):
        http.add(RDAP, FakeResponse(429))
        http.add(INTERNETDB, FakeResponse(429))
        http.add(IPAPI, FakeResponse(429, headers={"X-Ttl": "17"}))
        assert sources.run("rdap", "8.8.8.8")["retry_after"] == 10
        assert sources.run("internetdb", "8.8.8.8")["retry_after"] == 10
        result = sources.run("ipapi", "8.8.8.8")
        assert result["ok"] is False and 17 <= result["retry_after"] <= 18

    def test_ipapi_exhausted_quota_carries_retry_after(self, http):
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY, headers={"X-Rl": "0", "X-Ttl": "30"}))
        assert sources.run("ipapi", "8.8.8.8")["ok"] is True
        blocked = sources.run("ipapi", "8.8.4.4")
        assert blocked["ok"] is False and 30 <= blocked["retry_after"] <= 31
        assert len(http.calls) == 1  # 막힌 동안에는 호출하지 않는다

    def test_ordinary_errors_have_no_retry_after(self, http):
        http.add(RDAP, requests.Timeout())
        assert "retry_after" not in sources.run("rdap", "8.8.8.8")


class TestApi:
    def test_config_announces_batch_limits(self, call):
        assert call("GET", "/api/config").get_json()["batch"] == {"max_ips": config.BATCH_MAX_IPS, "passive_only": True}

    def test_rate_limited_lookup_is_a_normal_200_with_retry_after(self, call, limits, http, log_file):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        count = config.RATE_LIMITS["rdap"][0]
        responses = [call("POST", "/api/source/rdap", json={"ip": ip}) for ip in public_ips(count + 2)]
        assert all(response.status_code == 200 for response in responses)
        body = responses[-1].get_json()
        assert body["ok"] is False and body["retry_after"] > 0
        assert len(http.calls) == count
        assert log_file.read_text(encoding="utf-8").splitlines()[-1].endswith("result=error active_scan=no cached=no")

    def test_there_is_no_batch_endpoint_that_could_skip_checks(self, call, app):
        """일괄 조회 전용 엔드포인트를 두지 않는다. 모든 조회가 기존 보안 검사·분류·캐시 경로를 탄다."""
        rules = {rule.rule for rule in app.url_map.iter_rules()}
        assert not any("batch" in rule for rule in rules)
        assert call("POST", "/api/source/rdap", json={"ip": "8.8.8.8, 1.1.1.1"}).status_code == 400
        assert call("POST", "/api/source/rdap", json={"ip": ["8.8.8.8", "1.1.1.1"]}).status_code == 400
        assert call("POST", "/api/scan", json={"ip": "8.8.8.8, 1.1.1.1", "scope": "common", "confirm": True}).status_code == 400


class TestUi:
    @pytest.fixture()
    def script(self):
        return (ROOT / "static" / "app.js").read_text(encoding="utf-8")

    def function_body(self, script, name):
        start = script.index(f"function {name}(")
        return script[start:script.index("\n}\n", start)]

    def test_page_has_batch_table(self, call):
        page = call("GET", "/").get_data(as_text=True)
        for needle in ('id="batch"', 'id="batch-rows"', 'id="batch-stop"', 'id="batch-json"', 'id="batch-csv"', "일괄 조회"):
            assert needle in page
        assert "<script>" not in page

    def test_batch_never_touches_the_scan_api(self, script):
        for name in ("startBatch", "runBatch", "batchFetch", "showBatchDetail"):
            body = self.function_body(script, name)
            assert "/api/scan" not in body and "startScan" not in body and "confirm" not in body

    def test_batch_is_refused_while_active_scan_is_checked(self, script):
        body = self.function_body(script, "submitTokens")
        refuse = body.index("여러 IP 일괄 조회는 패시브 전용입니다")
        assert body.index('$("active-toggle").checked') < refuse < body.index("startBatch(tokens")

    def test_batch_waits_for_retry_after_and_goes_one_ip_at_a_time(self, script):
        # 재시도 규칙은 단일 조회와 함께 쓰는 static/retry.js 에 있다 (tests/test_retry.py).
        assert "Retry.run(" in self.function_body(script, "batchFetch")
        run = self.function_body(script, "runBatch")
        assert "for (const item of batch.items)" in run and "await Promise.all(names.map" in run
        assert "/api/classify" in run  # 검증·분류가 먼저

    def test_no_inner_html_anywhere(self, script):
        assert "innerHTML" not in script

    def test_readme_explains_batch(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "일괄 조회" in readme and "패시브 전용" in readme
