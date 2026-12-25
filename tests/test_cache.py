"""SQLite 캐시 테스트 (스펙 8장, 13.2 규칙 2).

- TTL 6시간, 소스별 조정
- 덮어쓰지 않고 쌓기(스냅샷)
- 능동 스캔 결과·실패·생략은 캐시 제외
- refresh("새로 조회")와 UI 표시
"""
import sqlite3
import stat

import pytest
import requests

import cache as cache_module
import config
import sources
from conftest import BASE_URL, ROOT, TEST_PORT, TEST_TOKEN, WAIT, FakeResponse
from test_sources import ARIN_BODY, INTERNETDB, IPAPI, IPAPI_BODY, RDAP

HOUR = 3600


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def cache_path(tmp_path):
    return tmp_path / "cache.sqlite"


@pytest.fixture()
def store(cache_path, clock):
    return cache_module.Cache(str(cache_path), ttl=6 * HOUR, clock=clock)


def rows(path):
    connection = sqlite3.connect(str(path))
    try:
        return connection.execute("SELECT ip, source, origin, result_json, ts FROM cache ORDER BY id").fetchall()
    finally:
        connection.close()


def passive(data, fetched_at="2026-12-13T00:00:00Z"):
    return {"ok": True, "origin": "passive", "cached": False, "fetched_at": fetched_at, "indicators": [], "data": data}


# ── cache.Cache 단위 테스트 ──────────────────────────────────────────
class TestCacheStore:
    def test_default_ttl_is_six_hours(self):
        assert config.CACHE_TTL == 6 * HOUR

    def test_miss_then_hit_marks_cached_and_keeps_lookup_time(self, store):
        assert store.get("8.8.8.8", "rdap") is None
        assert store.put("8.8.8.8", "rdap", passive({"org": "Google LLC"})) is True
        hit = store.get("8.8.8.8", "rdap")
        assert hit["cached"] is True
        assert hit["fetched_at"] == "2026-12-13T00:00:00Z"  # 조회 시각은 처음 받아 온 때 그대로
        assert hit["origin"] == "passive"
        assert hit["data"] == {"org": "Google LLC"}

    def test_keyed_by_ip_and_source(self, store):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        assert store.get("8.8.4.4", "rdap") is None
        assert store.get("8.8.8.8", "internetdb") is None

    def test_expires_after_ttl(self, store, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        clock.advance(6 * HOUR - 1)
        assert store.get("8.8.8.8", "rdap") is not None
        clock.advance(1)
        assert store.get("8.8.8.8", "rdap") is None

    def test_ttl_can_differ_per_source(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=6 * HOUR, ttl_by_source={"ipapi": HOUR, "rdap": 0}, clock=clock)
        for name in ("internetdb", "ipapi", "rdap"):
            store.put("8.8.8.8", name, passive({"n": 1}))
        assert store.get("8.8.8.8", "rdap") is None  # TTL 0: 읽지 않는다
        clock.advance(HOUR)
        assert store.get("8.8.8.8", "ipapi") is None
        assert store.get("8.8.8.8", "internetdb") is not None

    def test_snapshots_accumulate_and_are_never_overwritten(self, store, cache_path, clock):
        store.put("8.8.8.8", "internetdb", passive({"ports": [53]}, "2026-12-13T00:00:00Z"))
        clock.advance(HOUR)
        store.put("8.8.8.8", "internetdb", passive({"ports": [53, 443]}, "2026-12-13T01:00:00Z"))

        assert store.get("8.8.8.8", "internetdb")["data"] == {"ports": [53, 443]}  # 읽을 때는 최신 것
        history = store.history("8.8.8.8", "internetdb")
        assert [item["result"]["data"]["ports"] for item in history] == [[53], [53, 443]]
        assert history[0]["ts"] < history[1]["ts"]
        assert len(rows(cache_path)) == 2

    def test_expired_rows_stay_in_the_table(self, store, cache_path, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        clock.advance(30 * 24 * HOUR)
        assert store.get("8.8.8.8", "rdap") is None
        store.put("8.8.8.8", "rdap", passive({"n": 2}))
        assert [item["result"]["data"]["n"] for item in store.history("8.8.8.8", "rdap")] == [1, 2]

    def test_snapshots_are_deleted_only_in_prune(self):
        # 형식 v2: 같은 내용이면 가장 최근 행의 확인 시각(last_ts)만 고친다. 스냅샷을 지우는 곳은 여전히 prune 뿐이다.
        source = (ROOT / "cache.py").read_text(encoding="utf-8")
        text = source.upper()
        assert "DROP TABLE" not in text
        assert text.count("DELETE FROM CACHE") == 1
        prune = source[source.index("    def prune(") : source.index("    def prune_if_due(")]
        assert "DELETE FROM cache WHERE" in prune
        # cache 테이블을 고치는 문장은 둘뿐이다: 같은 내용의 확인 시각 갱신, 예전 형식 행의 last_ts 채우기.
        assert text.count("UPDATE CACHE SET") == 2 and "REPLACE INTO CACHE" not in text

    def test_active_results_are_refused(self, store, cache_path):
        active = {"ok": True, "origin": "active", "cached": False, "data": [{"port": 443}]}
        assert store.put("8.8.8.8", "portscan", active) is False
        assert store.get("8.8.8.8", "portscan") is None
        assert not cache_path.exists() or rows(cache_path) == []

    @pytest.mark.parametrize(
        "result",
        [
            {"ok": False, "origin": "passive", "error": "시간 초과"},
            {"ok": False, "origin": "passive", "skipped": "private_ip"},
            {"ok": True, "data": {}},  # origin 없음
        ],
    )
    def test_failures_and_skips_are_not_stored(self, store, cache_path, result):
        assert store.put("8.8.8.8", "rdap", result) is False
        assert not cache_path.exists() or rows(cache_path) == []

    def test_stored_row_keeps_origin_and_timestamp(self, store, cache_path, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        ((ip, source, origin, result_json, ts),) = rows(cache_path)
        assert (ip, source, origin, ts) == ("8.8.8.8", "rdap", "passive", clock.now)
        assert '"cached": false' in result_json

    def test_file_is_created_lazily_and_private(self, store, cache_path):
        assert not cache_path.exists()
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        assert stat.S_IMODE(cache_path.stat().st_mode) == 0o600

    def test_broken_cache_file_never_raises(self, tmp_path, clock):
        broken = tmp_path / "broken.sqlite"
        broken.write_bytes(b"this is not a sqlite database" * 10)
        store = cache_module.Cache(str(broken), ttl=6 * HOUR, clock=clock)
        assert store.get("8.8.8.8", "rdap") is None
        assert store.put("8.8.8.8", "rdap", passive({"n": 1})) is False
        assert store.history("8.8.8.8", "rdap") == []

    def test_unwritable_path_never_raises(self, tmp_path, clock):
        store = cache_module.Cache(str(tmp_path / "missing-dir" / "cache.sqlite"), ttl=6 * HOUR, clock=clock)
        assert store.get("8.8.8.8", "rdap") is None
        assert store.put("8.8.8.8", "rdap", passive({"n": 1})) is False

    def test_clock_going_backwards_is_a_miss(self, store, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        clock.advance(-HOUR)
        assert store.get("8.8.8.8", "rdap") is None


# ── sources.run 연동 ─────────────────────────────────────────────────
class TestRunWithCache:
    def test_second_lookup_is_served_from_cache_without_network(self, store, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53, 443], "hostnames": ["dns.google"]}))
        first = sources.run("internetdb", "8.8.8.8", cache=store)
        second = sources.run("internetdb", "8.8.8.8", cache=store)
        assert first["cached"] is False and second["cached"] is True
        assert len(http.calls) == 1
        assert second["data"] == first["data"]
        assert second["fetched_at"] == first["fetched_at"]
        assert second["indicators"] == first["indicators"]  # 13.2 규칙 1: 지표도 그대로
        assert (second["source"], second["ip"], second["ip_class"], second["origin"]) == (
            "internetdb", "8.8.8.8", "public", "passive",
        )

    def test_refresh_bypasses_cache_and_adds_a_snapshot(self, store, http):
        bodies = iter([{"ports": [53]}, {"ports": [53, 443]}])
        http.add(INTERNETDB, lambda url, kwargs: FakeResponse(200, next(bodies)))
        sources.run("internetdb", "8.8.8.8", cache=store)
        refreshed = sources.run("internetdb", "8.8.8.8", cache=store, refresh=True)
        assert refreshed["cached"] is False
        assert refreshed["data"]["ports"] == [53, 443]
        assert len(http.calls) == 2
        assert [item["result"]["data"]["ports"] for item in store.history("8.8.8.8", "internetdb")] == [[53], [53, 443]]
        assert sources.run("internetdb", "8.8.8.8", cache=store)["data"]["ports"] == [53, 443]
        assert len(http.calls) == 2

    def test_expired_entry_is_fetched_again(self, store, http, clock):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        sources.run("rdap", "8.8.8.8", cache=store)
        clock.advance(6 * HOUR + 1)
        assert sources.run("rdap", "8.8.8.8", cache=store)["cached"] is False
        assert len(http.calls) == 2
        history = store.history("8.8.8.8", "rdap")  # 내용이 같으면 행을 늘리지 않고 확인 시각만 갱신한다
        assert len(history) == 1 and history[0]["last_ts"] - history[0]["ts"] == 6 * HOUR + 1

    def test_errors_are_not_cached(self, store, http):
        http.add(RDAP, requests.Timeout())
        assert sources.run("rdap", "8.8.8.8", cache=store)["ok"] is False
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        result = sources.run("rdap", "8.8.8.8", cache=store)
        assert result["ok"] is True and result["cached"] is False
        assert len(http.calls) == 2

    def test_failed_refresh_keeps_previous_snapshot(self, store, http):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        sources.run("rdap", "8.8.8.8", cache=store)
        http.add(RDAP, requests.ConnectionError())
        assert sources.run("rdap", "8.8.8.8", cache=store, refresh=True)["ok"] is False
        again = sources.run("rdap", "8.8.8.8", cache=store)
        assert again["ok"] is True and again["cached"] is True

    def test_not_found_answers_are_cached_too(self, store, http):
        http.add(INTERNETDB, FakeResponse(404, {"detail": "No information available"}))
        sources.run("internetdb", "8.8.8.8", cache=store)
        second = sources.run("internetdb", "8.8.8.8", cache=store)
        assert second["cached"] is True and second["data"]["found"] is False
        assert len(http.calls) == 1

    @pytest.mark.parametrize("ip", ["192.168.0.10", "10.1.2.3", "127.0.0.1", "169.254.1.1"])
    def test_private_and_reserved_ips_never_touch_the_cache(self, store, cache_path, http, ip):
        result = sources.run("internetdb", ip, cache=store)
        assert "skipped" in result and result["cached"] is False
        assert http.calls == []
        assert not cache_path.exists()

    def test_disabled_source_does_not_serve_old_cache(self, store, http, monkeypatch):
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY))
        sources.run("ipapi", "8.8.8.8", cache=store)
        monkeypatch.setattr(config, "ENABLE_IPAPI", False)
        result = sources.run("ipapi", "8.8.8.8", cache=store)
        assert result["skipped"] == "disabled" and result["cached"] is False

    def test_ipv6_is_cached_under_normalized_address(self, store, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        sources.run("internetdb", "2001:4860:4860:0:0:0:0:8888", cache=store)
        assert sources.run("internetdb", "2001:4860:4860::8888", cache=store)["cached"] is True
        assert len(http.calls) == 1

    def test_without_cache_nothing_changes(self, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        assert sources.run("internetdb", "8.8.8.8")["cached"] is False
        assert sources.run("internetdb", "8.8.8.8")["cached"] is False
        assert len(http.calls) == 2


# ── API 연동 ─────────────────────────────────────────────────────────
@pytest.fixture()
def cached_app(log_file, scan_manager, store):
    from app import create_app

    return create_app(
        port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=scan_manager, cache=store
    )


@pytest.fixture()
def post(cached_app):
    client = cached_app.test_client()

    def _post(path, body, token=TEST_TOKEN, **kwargs):
        headers = {config.TOKEN_HEADER: token} if token else {}
        return client.post(path, base_url=BASE_URL, headers=headers, json=body, **kwargs)

    _post.client = client
    return _post


class TestApiCache:
    def test_second_request_is_cached_and_refresh_refetches(self, post, http, store):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53, 443]}))
        first = post("/api/source/internetdb", {"ip": "8.8.8.8"}).get_json()
        second = post("/api/source/internetdb", {"ip": "8.8.8.8"}).get_json()
        assert (first["cached"], second["cached"]) == (False, True)
        assert second["fetched_at"] == first["fetched_at"]
        assert len(http.calls) == 1

        third = post("/api/source/internetdb", {"ip": "8.8.8.8", "refresh": True}).get_json()
        assert third["cached"] is False
        assert len(http.calls) == 2
        assert len(store.history("8.8.8.8", "internetdb")) == 1  # 같은 내용이라 스냅샷은 하나

        http.add(INTERNETDB, FakeResponse(200, {"ports": [53, 443, 853]}))
        post("/api/source/internetdb", {"ip": "8.8.8.8", "refresh": True})
        assert len(store.history("8.8.8.8", "internetdb")) == 2  # 달라지면 쌓는다

    @pytest.mark.parametrize("value", ["true", 1, "yes", None, False, [True]])
    def test_refresh_must_be_literal_true(self, post, http, value):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        post("/api/source/rdap", {"ip": "8.8.8.8"})
        assert post("/api/source/rdap", {"ip": "8.8.8.8", "refresh": value}).get_json()["cached"] is True
        assert len(http.calls) == 1

    def test_each_source_is_cached_separately(self, post, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY))
        for name in ("internetdb", "rdap", "ipapi"):
            assert post(f"/api/source/{name}", {"ip": "8.8.8.8"}).get_json()["cached"] is False
        for name in ("internetdb", "rdap", "ipapi"):
            assert post(f"/api/source/{name}", {"ip": "8.8.8.8"}).get_json()["cached"] is True
        assert len(http.calls) == 3

    def test_security_checks_come_before_the_cache(self, post, http):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        post("/api/source/rdap", {"ip": "8.8.8.8"})
        assert post("/api/source/rdap", {"ip": "8.8.8.8"}, token=None).status_code == 403
        response = post.client.post(
            "/api/source/rdap",
            base_url=BASE_URL,
            headers={config.TOKEN_HEADER: TEST_TOKEN, "Origin": "https://evil.example"},
            json={"ip": "8.8.8.8", "refresh": True},
        )
        assert response.status_code == 403
        assert post("/api/source/rdap", {"ip": "example.com", "refresh": True}).status_code == 400
        assert len(http.calls) == 1

    def test_audit_log_records_cache_hits(self, post, http, log_file):
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        post("/api/source/rdap", {"ip": "8.8.8.8"})
        post("/api/source/rdap", {"ip": "8.8.8.8"})
        lines = log_file.read_text(encoding="utf-8").splitlines()
        assert lines[0].endswith("result=ok active_scan=no cached=no")
        assert lines[1].endswith("result=ok active_scan=no cached=yes")

    def test_config_reports_cache_state(self, post, cached_app, call):
        client = cached_app.test_client()
        body = client.get("/api/config", base_url=BASE_URL, headers={config.TOKEN_HEADER: TEST_TOKEN}).get_json()
        assert body["cache"] == {"enabled": True, "ttl_seconds": 6 * HOUR}
        assert call("GET", "/api/config").get_json()["cache"] == {"enabled": False, "ttl_seconds": 0}

    def test_active_scan_results_are_never_cached(self, log_file, store, cache_path):
        """스캔을 두 번 돌리면 두 번 다 실제로 두드리고, 캐시 파일에는 아무것도 남지 않는다."""
        import time

        from app import create_app
        from scanner import portscan

        probed = []

        def probe(ip, port, timeout):
            probed.append(port)
            return 1.0 if port == 443 else None

        manager = portscan.ScanManager(probe=probe, identify=None)
        client = create_app(
            port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=manager, cache=store
        ).test_client()
        headers = {config.TOKEN_HEADER: TEST_TOKEN}

        for round_ in (1, 2):
            started = client.post(
                "/api/scan", base_url=BASE_URL, headers=headers,
                json={"ip": "192.168.0.10", "scope": "common", "confirm": True},
            )
            assert started.status_code == 202
            job_id = started.get_json()["job_id"]
            deadline = time.monotonic() + WAIT
            while time.monotonic() < deadline:
                snapshot = client.get(f"/api/scan/{job_id}", base_url=BASE_URL, headers=headers).get_json()
                if snapshot["status"] != "running":
                    break
                time.sleep(0.02)
            assert snapshot["status"] == "done"
            assert [entry["port"] for entry in snapshot["ports"]] == [443]
            assert "cached" not in snapshot or snapshot["cached"] is False
            assert len(probed) == round_ * len(config.SCAN_PORTS_COMMON)

        assert not cache_path.exists()


# ── 기본 설정·UI ─────────────────────────────────────────────────────
class TestCacheDefaults:
    def test_default_app_uses_config_file_and_ttl(self, monkeypatch, tmp_path, log_file):
        from app import create_app

        monkeypatch.setattr(config, "CACHE_FILE", str(tmp_path / "default.sqlite"))
        application = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file))
        store = application.extensions["ipscope_cache"]
        assert store.path == str(tmp_path / "default.sqlite")
        assert store.ttl == 6 * HOUR

    def test_cache_can_be_turned_off(self, monkeypatch, log_file):
        from app import create_app

        monkeypatch.setattr(config, "CACHE_ENABLED", False)
        application = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file))
        assert application.extensions["ipscope_cache"] is None

    def test_cache_file_is_gitignored(self):
        assert "cache.sqlite" in (ROOT / ".gitignore").read_text(encoding="utf-8").split()

    def test_page_has_cache_bar_with_refresh_button(self, call):
        page = call("GET", "/").get_data(as_text=True)
        assert 'id="cache-bar"' in page and 'id="cache-text"' in page
        assert 'id="cache-refresh"' in page and "새로 조회" in page
        assert "<script>" not in page  # 인라인 스크립트 없음 (CSP)

    def test_frontend_refresh_sends_flag_and_never_starts_a_scan(self):
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        start = script.index("function refreshCached()")
        body = script[start:script.index("\n}\n", start)]
        assert "refresh: true" in body
        assert "/api/scan" not in body and "startScan" not in body and "startLookup" not in body
        assert "innerHTML" not in script

    def test_greynoise_stays_deeplink_only(self, call):
        """GreyNoise 는 아직 소스 모듈이 없다: 레지스트리에 없고 딥링크만 제공한다."""
        assert "greynoise" not in sources.REGISTRY
        names = [link["name"] for link in call("GET", "/api/config").get_json()["deeplinks"]]
        assert names == ["virustotal", "abuseipdb", "greynoise"]
