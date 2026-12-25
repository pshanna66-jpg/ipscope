"""최근 조회 목록, 달라진 점 표시, 주소(?ip=)로 조회하기.

서버: 캐시 스냅샷을 읽기만 하는 cache.latest / cache.recent, GET /api/recent, 새로 받은 결과에 붙는 previous.
화면: static/app.js 를 node 에서 가짜 DOM·가짜 서버 응답으로 돌려 본다 (tests/history_scenarios.js).
"""
import json
import os
import re
import shutil
import sqlite3
import subprocess

import pytest

import cache as cache_module
import config
import sources
from conftest import BASE_URL, ROOT, TEST_PORT, TEST_TOKEN, FakeResponse
from test_sources import INTERNETDB

NODE = shutil.which("node")
HOUR = 3600
HOME = {"welcome": True, "results": False, "batch": False}
SINGLE = {"welcome": False, "results": True, "batch": False}
BATCH = {"welcome": False, "results": False, "batch": True}
HOSTILE = '<img src=x onerror="alert(1)">'
SINCE = r"이전 조회\(12\. 14\. 09:00, .+ 전\)"
ALL_COMPARED = "비교한 소스: Shodan InternetDB, VirusTotal, AbuseIPDB, DNSBL, ip-api"


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def cache_path(tmp_path):
    return tmp_path / "cache.sqlite"


@pytest.fixture()
def store(cache_path, clock):
    return cache_module.Cache(str(cache_path), ttl=6 * HOUR, clock=clock)


@pytest.fixture()
def client(log_file, scan_manager, store):
    from app import create_app

    return create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=scan_manager, cache=store).test_client()


@pytest.fixture()
def get(client):
    def _get(path, token=TEST_TOKEN, host=BASE_URL, origin=None):
        headers = {config.TOKEN_HEADER: token} if token else {}
        if origin:
            headers["Origin"] = origin
        return client.get(path, base_url=host, headers=headers)

    return _get


def passive(data, fetched_at="2026-12-13T00:00:00Z"):
    return {"ok": True, "origin": "passive", "cached": False, "fetched_at": fetched_at, "indicators": [], "data": data}


def row_count(path):
    connection = sqlite3.connect(str(path))
    try:
        return connection.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
    finally:
        connection.close()


# ── 캐시: 읽기 전용 조회 ─────────────────────────────────────────────
class TestCacheReads:
    def test_latest_ignores_ttl_and_returns_the_newest(self, store, clock):
        assert store.latest("8.8.8.8", "rdap") is None
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        clock.now += 100 * HOUR  # TTL 을 한참 넘겨도 직전 스냅샷으로는 쓸 수 있다
        store.put("8.8.8.8", "rdap", passive({"n": 2}))
        clock.now += 100 * HOUR
        assert store.get("8.8.8.8", "rdap") is None
        assert store.latest("8.8.8.8", "rdap")["data"] == {"n": 2}
        assert store.latest("8.8.4.4", "rdap") is None and store.latest("8.8.8.8", "ipapi") is None

    def test_recent_is_newest_first_with_the_latest_snapshot_per_source(self, store, clock):
        for ip, source, n in (("1.1.1.1", "rdap", 1), ("8.8.8.8", "rdap", 2), ("8.8.8.8", "ipapi", 3), ("1.1.1.1", "rdap", 4), ("9.9.9.9", "rdap", 5)):
            clock.now += 60
            store.put(ip, source, passive({"n": n}))
        items = store.recent(10)
        assert [item["ip"] for item in items] == ["9.9.9.9", "1.1.1.1", "8.8.8.8"]
        assert items[1]["sources"]["rdap"]["data"] == {"n": 4}  # 같은 소스는 가장 최근 것만
        assert set(items[2]["sources"]) == {"rdap", "ipapi"}
        assert items[0]["ts"] == clock.now

    def test_recent_respects_the_limit(self, store, clock):
        for index in range(5):
            clock.now += 1
            store.put(f"8.8.8.{index}", "rdap", passive({}))
        assert [item["ip"] for item in store.recent(2)] == ["8.8.8.4", "8.8.8.3"]
        assert store.recent(0) == [] and store.recent(-1) == [] and store.recent("5") == []

    def test_reads_do_not_create_or_change_the_file(self, store, cache_path):
        assert store.recent(5) == [] and store.latest("8.8.8.8", "rdap") is None
        assert not cache_path.exists()
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        before = cache_path.read_bytes()
        store.recent(5)
        store.latest("8.8.8.8", "rdap")
        assert cache_path.read_bytes() == before

    def test_broken_rows_and_files_are_survived(self, store, cache_path):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        connection = sqlite3.connect(str(cache_path))
        with connection:
            connection.execute("INSERT INTO cache (ip, source, origin, result_json, ts) VALUES ('8.8.8.8', 'ipapi', 'passive', '{broken', 1)")
        connection.close()
        assert set(store.recent(5)[0]["sources"]) == {"rdap"}
        assert store.latest("8.8.8.8", "ipapi") is None
        cache_path.write_bytes(b"not a database")
        fresh = cache_module.Cache(str(cache_path), ttl=HOUR)
        assert fresh.recent(5) is None and fresh.latest("8.8.8.8", "rdap") is None


# ── 새로 받은 결과에 붙는 직전 스냅샷 ────────────────────────────────
class TestPreviousSnapshot:
    def test_first_lookup_has_no_previous(self, store, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53], "vulns": [], "cpes": [], "hostnames": [], "tags": []}))
        result = sources.run("internetdb", "8.8.8.8", cache=store)
        assert result["ok"] is True and "previous" in result and result["previous"] is None

    def test_cache_hit_carries_no_previous(self, store, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53], "vulns": [], "cpes": [], "hostnames": [], "tags": []}))
        sources.run("internetdb", "8.8.8.8", cache=store)
        hit = sources.run("internetdb", "8.8.8.8", cache=store)
        assert hit["cached"] is True and "previous" not in hit
        assert len(http.calls) == 1

    def test_fresh_result_carries_the_snapshot_before_it(self, store, http, clock):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53], "vulns": [], "cpes": [], "hostnames": [], "tags": []}))
        first = sources.run("internetdb", "8.8.8.8", cache=store)
        clock.now += 7 * HOUR  # TTL 이 지나 새로 받는다
        second = sources.run("internetdb", "8.8.8.8", cache=store)
        assert second["cached"] is False
        assert second["previous"] == {"fetched_at": first["fetched_at"], "data": first["data"]}
        refreshed = sources.run("internetdb", "8.8.8.8", cache=store, refresh=True)
        assert refreshed["previous"]["data"] == second["data"]

    def test_previous_is_never_written_back_into_the_cache(self, store, http, cache_path):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53], "vulns": [], "cpes": [], "hostnames": [], "tags": []}))
        for _ in range(3):
            sources.run("internetdb", "8.8.8.8", cache=store, refresh=True)
        connection = sqlite3.connect(str(cache_path))
        stored = [text for (text,) in connection.execute("SELECT result_json FROM cache")]
        connection.close()
        assert len(stored) == 1 and not any("previous" in text for text in stored)  # 같은 내용은 한 행

    def test_failed_lookup_has_no_previous(self, store, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53], "vulns": [], "cpes": [], "hostnames": [], "tags": []}))
        sources.run("internetdb", "8.8.8.8", cache=store)
        http.add(INTERNETDB, FakeResponse(500, {}))
        failed = sources.run("internetdb", "8.8.8.8", cache=store, refresh=True)
        assert failed["ok"] is False and "previous" not in failed

    def test_without_a_cache_there_is_nothing_to_compare(self, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53], "vulns": [], "cpes": [], "hostnames": [], "tags": []}))
        assert "previous" not in sources.run("internetdb", "8.8.8.8")

    def test_private_ip_is_still_skipped_untouched(self, store):
        result = sources.run("internetdb", "192.168.0.1", cache=store)
        assert result["skipped"] == "private_ip" and "previous" not in result


# ── GET /api/recent ──────────────────────────────────────────────────
class TestRecentApi:
    def fill(self, store, clock):
        for ip, source, data in (
            ("1.1.1.1", "internetdb", {"found": True, "ports": [53]}),
            ("8.8.8.8", "virustotal", {"found": True, "malicious": 1}),
            ("8.8.8.8", "rdap", {"found": False}),
        ):
            clock.now += 60
            store.put(ip, source, passive(data, fetched_at="2026-12-13T01:02:03Z"))

    def test_lists_recent_ips_newest_first(self, get, store, clock):
        self.fill(store, clock)
        body = get("/api/recent").get_json()
        assert body["ok"] is True and body["enabled"] is True and body["limit"] == config.RECENT_MAX_IPS
        assert [item["ip"] for item in body["items"]] == ["8.8.8.8", "1.1.1.1"]
        first = body["items"][0]
        assert first["last_fetched_at"] == "2027-01-15T08:03:00Z"  # 스냅샷이 저장된 시각(UTC)
        assert first["sources"]["virustotal"] == {"ok": True, "data": {"found": True, "malicious": 1}, "fetched_at": "2026-12-13T01:02:03Z"}
        assert set(first["sources"]) == {"virustotal", "rdap"}

    def test_limit_is_enforced(self, get, store, clock, monkeypatch):
        monkeypatch.setattr(config, "RECENT_MAX_IPS", 2)
        for index in range(4):
            clock.now += 1
            store.put(f"8.8.8.{index}", "rdap", passive({}))
        assert [item["ip"] for item in get("/api/recent").get_json()["items"]] == ["8.8.8.3", "8.8.8.2"]
        assert 0 < config.RECENT_MAX_IPS <= 50

    def test_empty_cache_gives_an_empty_list(self, get, cache_path):
        assert get("/api/recent").get_json()["items"] == []
        assert not cache_path.exists()  # 읽기만 한다 — 파일도 만들지 않는다

    def test_goes_through_the_same_security_checks(self, get, store, clock):
        self.fill(store, clock)
        assert get("/api/recent", token=None).status_code == 403
        assert get("/api/recent", token="wrong").status_code == 403
        assert get("/api/recent", host="http://evil.example").status_code == 403
        assert get("/api/recent", origin="http://evil.example").status_code == 403
        for response in (get("/api/recent", token=None), get("/api/recent", host="http://evil.example")):
            assert "8.8.8.8" not in response.get_data(as_text=True)

    def test_is_read_only(self, client, get, store, clock, cache_path, http, log_file):
        self.fill(store, clock)
        before = (cache_path.read_bytes(), row_count(cache_path))
        logged = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
        assert get("/api/recent").status_code == 200
        assert (cache_path.read_bytes(), row_count(cache_path)) == before
        assert http.calls == []  # 외부로 나가는 것이 없다
        assert (log_file.read_text(encoding="utf-8") if log_file.exists() else "") == logged
        headers = {config.TOKEN_HEADER: TEST_TOKEN}
        for method in ("post", "put", "delete"):
            assert getattr(client, method)("/api/recent", base_url=BASE_URL, headers=headers, json={}).status_code == 405

    def test_reports_when_the_cache_is_off(self, log_file, scan_manager):
        from app import create_app

        client = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=scan_manager, use_cache=False).test_client()
        body = client.get("/api/recent", base_url=BASE_URL, headers={config.TOKEN_HEADER: TEST_TOKEN}).get_json()
        assert body == {"ok": True, "enabled": False, "limit": config.RECENT_MAX_IPS, "items": []}

    def test_rows_that_are_not_public_ips_are_dropped(self, get, store, clock, cache_path):
        self.fill(store, clock)
        connection = sqlite3.connect(str(cache_path))
        with connection:
            for ip in ("192.168.0.1", "127.0.0.1", HOSTILE, "example.com"):
                clock.now += 1
                connection.execute(
                    "INSERT INTO cache (ip, source, origin, result_json, ts) VALUES (?, 'rdap', 'passive', ?, ?)",
                    (ip, json.dumps(passive({})), clock.now),
                )
        connection.close()
        response = get("/api/recent")
        assert [item["ip"] for item in response.get_json()["items"]] == ["8.8.8.8", "1.1.1.1"]
        assert "onerror" not in response.get_data(as_text=True)

    def test_unknown_sources_and_keys_are_not_exposed(self, get, store, clock, monkeypatch):
        monkeypatch.setitem(config.API_KEYS, "virustotal", "SECRET-KEY-VALUE")
        store.put("8.8.8.8", "retired_source", passive({"n": 1}))
        self.fill(store, clock)
        response = get("/api/recent")
        assert "retired_source" not in response.get_data(as_text=True)
        assert "SECRET-KEY-VALUE" not in response.get_data(as_text=True)

    def test_unreadable_cache_is_an_error_not_a_crash(self, get, cache_path):
        cache_path.write_bytes(b"not a database")
        response = get("/api/recent")
        assert response.status_code == 500 and response.get_json()["ok"] is False

    def test_page_ignores_the_ip_parameter_on_the_server(self, client):
        plain = client.get("/", base_url=BASE_URL).get_data(as_text=True)
        with_ip = client.get(f"/?ip={HOSTILE}&scan=1", base_url=BASE_URL).get_data(as_text=True)
        assert with_ip == plain and "onerror" not in with_ip  # 주소 값은 페이지에 찍히지 않는다


# ── 화면 ─────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run(
        [NODE, str(ROOT / "tests" / "history_scenarios.js")],
        capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="Asia/Seoul"),
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def script():
    return (ROOT / "static" / "app.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def css():
    return (ROOT / "static" / "style.css").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def page():
    return (ROOT / "templates" / "index.html").read_text(encoding="utf-8")


def function_body(script, name):
    start = script.index(f"function {name}(")
    return script[start : script.index("\n}\n", start)]


class TestAddress:
    def test_opening_with_ip_looks_it_up_passively(self, played):
        opened = played["opened"]
        assert opened["screen"] == SINGLE and opened["input"] == "10.0.0.1" and opened["ips"] == ["10.0.0.1"]
        assert json.loads(opened["activeScan"]) == {"performed": False}
        assert opened["pushes"] == []  # 주소에서 온 조회는 주소를 다시 쓰지 않는다

    def test_address_can_never_start_a_scan(self, played):
        # ?scan=1&active=true&confirm=true&scope=nmap_all 이 붙어 있고 체크박스까지 켜져 있었다
        opened = played["opened"]
        assert opened["scans"] == [] and opened["classify"] == [] and opened["modalHidden"] is True
        assert opened["toggle"] is False and opened["badge"] == "패시브 전용"
        again = played["backWithToggle"]
        assert again == {"scans": [], "classify": 0, "modalHidden": True, "toggle": False, "activeScan": False}

    def test_each_lookup_updates_the_address(self, played):
        assert played["pushes"] == ["/?ip=10.0.0.2", "/?ip=10.0.0.3", "/?ip=10.0.0.1,10.0.0.2", "/?ip=2001%3Adb8%3A%3A1", "/"]

    def test_token_and_scan_state_never_enter_the_address(self, played, script):
        assert played["pushedToken"] is False
        assert played["confirmedScan"] == {"pushes": ["/?ip=10.0.0.3"], "scans": 1}
        body = function_body(script, "writeAddress")
        assert "TOKEN" not in body and "scan" not in body and "pushState" in body
        assert "TOKEN" not in function_body(script, "addressIps")
        assert script.count("pushState") == 1 and "replaceState" not in script

    def test_back_and_forward_follow_the_address(self, played):
        assert played["back"] == {"screen": SINGLE, "input": "10.0.0.3", "ips": ["10.0.0.3"], "pushed": 0, "changes": "changed"}
        assert played["backBatch"] == {"screen": BATCH, "input": "10.0.0.1, 10.0.0.2, 10.0.0.3", "classify": 3, "pushed": 0}
        assert played["backHome"] == {"screen": HOME, "pushed": 0, "result": True}
        assert played["backHomeTwice"] == HOME and played["emptyParam"] == HOME

    def test_address_values_get_the_same_validation(self, played):
        bad = played["badAddress"]
        assert bad["screen"] == HOME and bad["error"] == "올바른 IP 주소가 아님" and bad["errorHidden"] is False
        assert bad["input"] == "<script>alert(1)</script>" and bad["scans"] == []
        assert played["tooMany"]["error"] == "한 번에 3개까지 조회할 수 있습니다 (입력 4개)."
        assert played["longAddress"] == played["constants"]["addressMax"] == 4000

    def test_going_back_closes_an_open_scan_dialog(self, played):
        assert played["backFromModal"] == {"modalOpen": True, "modalHidden": True, "scans": [], "request": True}

    def test_address_path_is_passive_in_code(self, script):
        body = function_body(script, "applyAddress")
        assert "resetMode()" in body and "submitTokens(tokens, { fromAddress: true })" in body
        assert "startScan" not in body and "openModal" not in body
        submit = function_body(script, "submitTokens")
        assert 'const wantsScan = !opts.fromAddress && $("active-toggle").checked;' in submit
        assert submit.count('$("active-toggle").checked') == 1  # 스캔 여부는 이 한 줄로만 정한다
        assert submit.index("if (!wantsScan)") < submit.index("openModal(")
        assert 'window.addEventListener("popstate", applyAddress)' in script and "loadConfig().then(() => applyAddress({ initial: true }))" in script


class TestChanges:
    def test_first_lookup(self, played):
        assert played["opened"]["changes"] == {"shown": True, "state": "first", "summary": "첫 조회 — 이 IP의 이전 기록이 없습니다.", "items": [], "note": ""}

    def test_nothing_changed_is_one_line(self, played):
        same = played["same"]
        assert same["state"] == "same" and same["items"] == [] and same["note"] == ALL_COMPARED
        assert re.fullmatch(SINCE + "와 같음", same["summary"])

    def test_every_tracked_field_is_reported(self, played):
        changed = played["changed"]
        assert re.fullmatch(SINCE + " 이후 달라진 점 10건", changed["summary"])
        assert changed["items"] == [
            ["added", "열린 포트 추가: 22, 8080"],
            ["removed", "열린 포트 사라짐: 53"],
            ["added", "추정 CVE 추가: CVE-2024-0001"],
            ["added", f"호스트명 추가: {HOSTILE}"],  # 외부 값은 글자 그대로 들어간다
            ["changed", "VirusTotal 악성: 0 → 3"],
            ["changed", "VirusTotal 의심: 1 → 0"],
            ["changed", "AbuseIPDB 점수: 0% → 40%"],
            ["added", "블랙리스트 새로 등재: list0.example"],  # 직전에 조회 불가였던 list2 는 빠진다
            ["changed", "ASN: AS64500 Example → AS64501 Other"],
            ["changed", "조직: Example Org → Other Org"],
        ]

    def test_cached_results_are_not_compared(self, played):
        cached = played["cachedOnly"]
        assert cached["state"] == "none" and cached["items"] == [] and "비교하지 않았습니다" in cached["summary"]

    def test_refresh_fetches_and_then_compares(self, played):
        assert played["refreshed"]["refreshCalls"] == 6
        assert played["refreshed"]["changes"]["state"] == "changed" and len(played["refreshed"]["changes"]["items"]) == 10

    def test_unavailable_sources_are_not_changes(self, played):
        failing = played["failing"]  # InternetDB·VirusTotal 이 이번에 조회 불가
        assert failing["state"] == "same" and failing["items"] == []
        assert failing["note"] == "비교한 소스: AbuseIPDB, DNSBL, ip-api"
        assert played["allFailed"] == {"shown": False}

    def test_mixed_sources_are_explained(self, played):
        mixed = played["mixed"]
        assert mixed["state"] == "same"
        assert mixed["note"] == "비교한 소스: Shodan InternetDB, DNSBL, ip-api · 이전 기록 없음: VirusTotal · 캐시에서 꺼내 비교하지 않음: AbuseIPDB"

    def test_virustotal_record_appearing_is_a_change(self, played):
        assert played["vtAppeared"]["items"] == [["changed", "VirusTotal: 분석 기록 없음 → 악성 2 · 의심 0"]]

    def test_long_lists_are_cut(self, played):
        first = played["manyPorts"]["items"][0]
        assert first == ["added", "열린 포트 추가: " + ", ".join(str(8000 + i) for i in range(10)) + " 외 4건"]
        assert played["constants"]["listMax"] == 10

    def test_waits_until_all_sources_arrived(self, played):
        assert played["pending"] == {"shown": True, "state": "pending", "summary": "조회가 끝나면 직전 기록과 비교합니다.", "items": [], "note": ""}
        assert played["afterPending"] == "changed"

    def test_hidden_for_private_ips_and_without_cache(self, played):
        assert played["privateIp"] == {"shown": False} and played["cacheOff"] == {"shown": False}

    def test_batch_detail_shows_the_same_comparison(self, played):
        assert played["batchDetail"]["state"] == "changed" and len(played["batchDetail"]["items"]) == 10
        assert played["batchDetailSame"] == "same"

    def test_previous_snapshot_stays_out_of_exports(self, played):
        assert played["exported"] == {"hasPrevious": False, "hasSources": True}

    def test_block_sits_above_the_cards(self, page):
        assert page.index('id="cache-bar"') < page.index('<section id="changes"') < page.index('id="card-ports"')
        assert '<section id="changes" class="changes" aria-labelledby="changes-title" hidden>' in page


class TestRecentList:
    def test_rows_show_ip_verdict_and_time(self, played):
        rows = played["recent"]["rows"]
        assert [(row["ip"], row["level"], row["label"]) for row in rows[:4]] == [
            ("10.0.0.3", "danger", "위험"), ("10.0.0.2", "warn", "주의"), ("10.0.0.1", "none", "특이 신호 없음"), ("10.0.0.9", "unknown", "판단 불가"),
        ]
        assert re.fullmatch(r"12\. 14\. 15:00 \(.+ 전\)", rows[0]["time"]) and rows[0]["exact"] == "2026. 12. 14. 15:00:00"
        assert rows[0]["title"] == "VT 6/92 · AbuseIPDB 0% · 블랙리스트 등재 없음 · 추정 CVE 1건"
        assert "AbuseIPDB(기록 없음)" in rows[1]["title"]

    def test_stored_snapshots_never_read_as_still_loading(self, played):
        assert all(row["level"] != "pending" for row in played["recent"]["rows"])

    def test_odd_entries_are_text_only_or_dropped(self, played):
        rows = played["recent"]["rows"]
        assert len(rows) == 5  # 문자열이 아닌 IP 와 null 은 버린다
        assert rows[4]["ip"] == HOSTILE and rows[4]["time"] == "시각 모름" and rows[4]["tags"] == "SPAN,SPAN,SPAN"

    def test_list_is_reloaded_when_home_comes_back(self, played):
        assert played["recent"]["calls"] == 1

    def test_click_looks_the_ip_up_again(self, played):
        click = played["recentClick"]
        assert click == {"screen": SINGLE, "input": "10.0.0.2", "ips": ["10.0.0.2"], "pushes": ["/?ip=10.0.0.2"], "scans": []}

    def test_click_with_active_scan_checked_still_needs_the_dialog(self, played):
        assert played["recentClickActive"] == {"modalOpen": True, "scans": [], "ips": []}

    def test_cache_off_empty_and_error_states(self, played):
        assert played["recent_disabled"][0]["state"] == "disabled" and "캐시가 꺼져 있어" in played["recent_disabled"][0]["message"]
        assert played["recent_empty"] == [{"message": "아직 조회한 IP가 없습니다.", "state": "empty"}]
        assert played["recent_error"] == [{"message": "최근 조회 목록을 불러오지 못했습니다 (캐시를 읽을 수 없음).", "state": "error"}]

    def test_nothing_is_kept_in_browser_storage(self, script):
        for needle in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "caches."):
            assert needle not in script, needle

    def test_page_has_the_list_and_says_where_it_comes_from(self, page):
        welcome = page[page.index('<section id="welcome"') : page.index('<section id="batch"')]
        assert 'id="recent-list"' in welcome and "cache.sqlite" in welcome and "브라우저에는 조회 기록을 저장하지 않습니다" in welcome


class TestStyleAndSafety:
    def test_no_html_injection_paths_or_inline_code(self, script, page):
        assert "innerHTML" not in script and "insertAdjacentHTML" not in script and "document.write" not in script
        assert page.count("<script") == 2 and "<style" not in page and " style=" not in page
        assert not re.search(r"\son[a-z]+=", page)

    def test_new_blocks_use_theme_variables_only(self, css):
        block = css[css.index(".welcome-side {") : css.index(".guide-list {")]
        assert ".recent-item" in block and ".changes" in block
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b", block)

    def test_long_values_wrap(self, css):
        for selector in (".recent-ip", ".changes-list"):
            body = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css).group(1)
            assert "overflow-wrap: anywhere" in body, selector
        assert "flex-wrap: wrap" in re.search(r"\.recent-item\s*\{([^}]*)\}", css).group(1)

    def test_readme_covers_the_three_features(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("최근 조회", "달라진 점", "새로 조회"):
            assert needle in readme, needle
