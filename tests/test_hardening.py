"""점검에서 나온 결함의 재현 테스트.

1. DNSBL 부분 결과의 캐시 (성공한 목록은 다시 묻지 않고, 일시적 에러였던 목록만 다시 묻는다)
3. 다른 사이트의 링크로 열린 페이지는 주소의 ?ip= 를 자동으로 조회하지 않는다
4. 서비스 백오프 중에는 한도 카운터가 줄지 않는다
5. 실행 중 캐시 파일이 지워져도 다음 저장에서 복구된다
6. IPSCOPE_PORT 가 비었거나 잘못된 값일 때
7. 캐시 형식 v2: 같은 내용은 새 행을 만들지 않는다, 예전 형식 파일의 자동 올림과 백업
8. RDAP 리다이렉트 제한과 응답 크기 상한
9. 접속 확인(선택): 켜면 쿠키 없는 요청은 토큰을 받지 못한다
(2번 TLS 1.3 은 tests/test_scan_details.py 의 TestTlsVersions)
"""
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time

import pytest

import cache as cache_module
import config
import ratelimit
import sources
from app import create_app
from conftest import BASE_URL, ROOT, TEST_PORT, TEST_TOKEN, FakeResponse
from sources import abuseipdb, base, dnsbl, ipapi, rdap, virustotal
from test_dnsbl import SPAMCOP, ZEN, FakeDns
from test_sources import ARIN_BODY, INTERNETDB, RDAP

HOUR = 3600
BARRACUDA = "b.barracudacentral.org"
NODE = shutil.which("node")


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
def dns(monkeypatch):
    fake = FakeDns()
    monkeypatch.setattr(dnsbl, "_query", fake)
    return fake


def passive(data, fetched_at="2026-12-13T00:00:00Z"):
    return {"ok": True, "origin": "passive", "cached": False, "fetched_at": fetched_at, "indicators": [], "data": data}


def by_list(result):
    return {entry["list"]: entry for entry in result["data"]}


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def sql(path, statement, *args):
    connection = sqlite3.connect(str(path))
    try:
        with connection:
            return connection.execute(statement, args).fetchall()
    finally:
        connection.close()


# ── 1. DNSBL 부분 결과 ───────────────────────────────────────────────
class TestDnsblPartialCache:
    def test_permanent_error_code_is_cached_and_stays_unavailable(self, dns, store):
        """Spamhaus 가 공용 리졸버 에러(.254)를 주는 환경: 성공한 목록을 TTL 동안 다시 묻지 않는다."""
        dns.set(ZEN, ("noerror", ["127.255.255.254"]))
        dns.set(SPAMCOP, ("noerror", ["127.0.0.2"]))
        first = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert (first["cached"], first["partial"]) == (False, True)
        second = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert second["cached"] is True and len(dns.calls) == 3  # DNS 재질의 없음
        entries = by_list(second)
        assert entries[ZEN]["status"] == "error" and entries[ZEN]["code"] == "127.255.255.254"  # 등재도 등재 아님도 아니다
        assert entries[SPAMCOP]["status"] == "listed" and entries[BARRACUDA]["status"] == "clean"
        assert second["partial"] is True

    def test_recent_list_gets_the_blacklist_snapshot(self, dns, store, log_file, scan_manager):
        dns.set(ZEN, ("noerror", ["127.255.255.254"]))
        sources.run("dnsbl", "8.8.8.8", cache=store)
        app = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=scan_manager, cache=store)
        body = app.test_client().get("/api/recent", base_url=BASE_URL, headers={config.TOKEN_HEADER: TEST_TOKEN}).get_json()
        (item,) = body["items"]
        statuses = {entry["list"]: entry["status"] for entry in item["sources"]["dnsbl"]["data"]}
        assert statuses == {ZEN: "error", SPAMCOP: "clean", BARRACUDA: "clean"}

    def test_transient_error_is_asked_again_and_only_that_list(self, dns, store):
        dns.set(ZEN, ("noerror", ["127.255.255.254"]))
        dns.set(SPAMCOP, dnsbl.DnsError("시간 초과"))
        first = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert by_list(first)[SPAMCOP] == {"list": SPAMCOP, "status": "error", "code": None, "codes": [], "detail": "시간 초과"}
        assert len(dns.calls) == 3

        second = sources.run("dnsbl", "8.8.8.8", cache=store)  # 여전히 시간 초과
        assert [name for name, _ in dns.calls[3:]] == [f"8.8.8.8.{SPAMCOP}"]
        assert by_list(second)[SPAMCOP]["status"] == "error" and by_list(second)[BARRACUDA]["status"] == "clean"

        dns.set(SPAMCOP, ("noerror", ["127.0.0.2"]))
        third = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert len(dns.calls) == 5 and dns.calls[4][0] == f"8.8.8.8.{SPAMCOP}"
        assert by_list(third)[SPAMCOP]["status"] == "listed" and third["cached"] is False
        assert third["previous"] is not None  # "달라진 점"의 비교 대상이 붙는다

        fourth = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert fourth["cached"] is True and len(dns.calls) == 5
        assert by_list(fourth)[SPAMCOP]["status"] == "listed"

    @pytest.mark.parametrize("answer", [dnsbl.DnsError("SERVFAIL"), ("noerror", ["127.255.255.255"]), ("noerror", ["10.1.2.3"])])
    def test_every_non_permanent_error_counts_as_transient(self, dns, store, answer):
        dns.set(BARRACUDA, answer)
        sources.run("dnsbl", "8.8.8.8", cache=store)
        sources.run("dnsbl", "8.8.8.8", cache=store)
        assert [name for name, _ in dns.calls[3:]] == [f"8.8.8.8.{BARRACUDA}"]

    def test_partial_refill_does_not_stretch_the_ttl_of_the_rest(self, dns, store, clock):
        dns.set(SPAMCOP, dnsbl.DnsError("시간 초과"))
        sources.run("dnsbl", "8.8.8.8", cache=store)
        clock.now += 5 * HOUR
        dns.set(SPAMCOP, ("nxdomain", []))
        sources.run("dnsbl", "8.8.8.8", cache=store)  # spamcop 만 다시 묻고 저장
        assert len(dns.calls) == 4
        clock.now += HOUR + 1  # 처음 전체를 물은 지 6시간이 지났다
        again = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert again["cached"] is False and len(dns.calls) == 7  # 전부 다시 묻는다

    def test_refresh_asks_every_list_again(self, dns, store):
        dns.set(ZEN, ("noerror", ["127.255.255.254"]))
        sources.run("dnsbl", "8.8.8.8", cache=store)
        sources.run("dnsbl", "8.8.8.8", cache=store, refresh=True)
        assert len(dns.calls) == 6

    def test_rate_limited_refill_still_serves_the_stored_result(self, dns, store, monkeypatch):
        dns.set(SPAMCOP, dnsbl.DnsError("시간 초과"))
        sources.run("dnsbl", "8.8.8.8", cache=store)
        monkeypatch.setattr(sources, "limiter", ratelimit.RateLimiter({"dnsbl": (1, 60)}))
        sources.run("dnsbl", "8.8.4.4", cache=store)  # 한도를 다 쓴다
        calls = len(dns.calls)
        result = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert result["ok"] is True and result["cached"] is True and len(dns.calls) == calls
        assert by_list(result)[BARRACUDA]["status"] == "clean"


# ── 4. 백오프 중에는 한도를 세지 않는다 ─────────────────────────────
class TestBackoffDoesNotSpendQuota:
    LIMITS = {"virustotal": ((4, 65), (480, config.DAY)), "abuseipdb": ((950, config.DAY),), "ipapi": ((1000, config.DAY),)}

    @pytest.fixture(autouse=True)
    def limited(self, monkeypatch):
        monkeypatch.setattr(config, "API_KEYS", {"virustotal": "k1", "abuseipdb": "k2", "greynoise": ""})
        monkeypatch.setattr(sources, "limiter", ratelimit.RateLimiter(self.LIMITS))

    def test_virustotal(self, http):
        virustotal.backoff.block(60)
        for _ in range(2):
            result = sources.run("virustotal", "8.8.8.8")
            assert result["ok"] is False and 59 <= result["retry_after"] <= 61 and "VirusTotal 한도 초과" in result["error"]
        assert sources.limiter.remaining("virustotal") == 480 and http.calls == []

    def test_abuseipdb(self, http):
        abuseipdb.backoff.block(600)
        assert sources.run("abuseipdb", "8.8.8.8")["retry_after"] >= 599
        assert sources.limiter.remaining("abuseipdb") == 950 and http.calls == []

    def test_ipapi(self, http, monkeypatch):
        monkeypatch.setattr(ipapi, "_blocked_until", time.monotonic() + 30)
        assert sources.run("ipapi", "8.8.8.8")["ok"] is False
        assert sources.limiter.remaining("ipapi") == 1000 and http.calls == []

    def test_real_calls_are_still_counted(self, http):
        http.add("https://www.virustotal.com/", FakeResponse(404))
        assert sources.run("virustotal", "8.8.8.8")["ok"] is True
        assert sources.limiter.remaining("virustotal") == 479


# ── 5. 캐시 파일이 사라져도 복구 ────────────────────────────────────
class TestCacheFileRecovery:
    def test_deleted_file_is_recreated_with_schema_and_600(self, store, cache_path):
        assert store.put("8.8.8.8", "rdap", passive({"n": 1})) is True
        os.remove(cache_path)
        assert store.put("8.8.8.8", "rdap", passive({"n": 2})) is True
        assert store.get("8.8.8.8", "rdap")["data"] == {"n": 2}
        assert mode(cache_path) == 0o600 and cache_path.stat().st_size > 0
        assert [item["ip"] for item in store.recent(5)] == ["8.8.8.8"]

    def test_new_file_is_never_world_readable(self, store, cache_path):
        old = os.umask(0)
        try:
            store.put("8.8.8.8", "rdap", passive({"n": 1}))
        finally:
            os.umask(old)
        assert mode(cache_path) == 0o600


# ── 6. IPSCOPE_PORT ──────────────────────────────────────────────────
class TestPortSetting:
    @pytest.mark.parametrize("value, port", [(None, 8765), ("", 8765), ("   ", 8765), ("9000", 9000), (" 1 ", 1), ("65535", 65535)])
    def test_empty_means_default(self, value, port):
        assert config.parse_port(value) == port

    @pytest.mark.parametrize("value", ["abc", "0", "65536", "-1", "80.5", "8765x", "٨٧٦٥"])
    def test_bad_values_are_explained(self, value):
        with pytest.raises(ValueError, match="IPSCOPE_PORT 값이 올바르지 않습니다"):
            config.parse_port(value)

    def _import_config(self, value):
        return subprocess.run(
            [sys.executable, "-c", "import config; print(config.PORT)"],
            cwd=str(ROOT), env=dict(os.environ, IPSCOPE_PORT=value), capture_output=True, text=True, timeout=60,
        )

    def test_empty_value_starts_on_the_default_port(self):
        done = self._import_config("")
        assert done.returncode == 0 and done.stdout.strip() == "8765"

    def test_bad_value_ends_with_one_line_not_a_stack(self):
        done = self._import_config("eighty")
        assert done.returncode != 0 and "Traceback" not in done.stderr
        assert "IPSCOPE_PORT 값이 올바르지 않습니다" in done.stderr and len(done.stderr.strip().splitlines()) == 1

    def test_example_and_readme_agree(self):
        assert "IPSCOPE_PORT=8765" in (ROOT / ".env.example").read_text(encoding="utf-8")
        assert "IPSCOPE_PORT" in (ROOT / "README.md").read_text(encoding="utf-8")


# ── 7. 캐시 형식 v2 ──────────────────────────────────────────────────
OLD_SCHEMA = """
CREATE TABLE cache (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, source TEXT NOT NULL,
    origin TEXT NOT NULL, result_json TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX cache_lookup ON cache (ip, source, ts);
"""


def old_file(path, entries):
    connection = sqlite3.connect(str(path))
    connection.executescript(OLD_SCHEMA)
    with connection:
        for ip, source, data, ts in entries:
            connection.execute(
                "INSERT INTO cache (ip, source, origin, result_json, ts) VALUES (?, ?, 'passive', ?, ?)",
                (ip, source, json.dumps(passive(data)), ts),
            )
    connection.close()
    os.chmod(path, 0o644)


class TestCacheFormatV2:
    def test_same_data_touches_the_row_instead_of_adding_one(self, store, cache_path, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}, "2026-12-13T00:00:00Z"))
        clock.now += 5 * HOUR
        store.put("8.8.8.8", "rdap", passive({"n": 1}, "2026-12-13T05:00:00Z"))
        (item,) = store.history("8.8.8.8", "rdap")
        assert item["last_ts"] - item["ts"] == 5 * HOUR
        clock.now += 5 * HOUR  # 처음 본 지 10시간, 마지막 확인 뒤 5시간 → TTL(6시간) 안
        hit = store.get("8.8.8.8", "rdap")
        assert hit is not None and hit["fetched_at"] == "2026-12-13T05:00:00Z"  # 마지막 확인 시각 기준
        clock.now += HOUR
        assert store.get("8.8.8.8", "rdap") is None

    def test_changed_data_adds_a_row_and_keeps_the_old_one(self, store, clock):
        for n in (1, 1, 2, 2, 1):
            clock.now += 60
            store.put("8.8.8.8", "rdap", passive({"n": n}))
        assert [item["result"]["data"]["n"] for item in store.history("8.8.8.8", "rdap")] == [1, 2, 1]

    def test_previous_still_reports_same_and_changed(self, store, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        first = sources.run("internetdb", "8.8.8.8", cache=store)
        same = sources.run("internetdb", "8.8.8.8", cache=store, refresh=True)
        assert first["previous"] is None and same["previous"]["data"] == same["data"]
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53, 443]}))
        changed = sources.run("internetdb", "8.8.8.8", cache=store, refresh=True)
        assert changed["previous"]["data"]["ports"] == [53] and changed["data"]["ports"] == [53, 443]

    def test_old_file_is_backed_up_then_upgraded_without_losing_rows(self, cache_path, clock):
        entries = [
            ("8.8.8.8", "rdap", {"n": 1}, clock.now - 9 * HOUR), ("8.8.8.8", "rdap", {"n": 1}, clock.now - HOUR),
            ("1.1.1.1", "rdap", {"n": 2}, clock.now - 2 * HOUR), ("9.9.9.9", "ipapi", {"n": 3}, clock.now - 30 * HOUR),
        ]
        old_file(cache_path, entries)
        original = cache_path.read_bytes()
        store = cache_module.Cache(str(cache_path), ttl=6 * HOUR, clock=clock)

        assert [item["ip"] for item in store.recent(10)] == ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
        assert store.recent(10)[0]["ts"] == clock.now - HOUR
        assert store.get("8.8.8.8", "rdap")["data"] == {"n": 1} and store.get("9.9.9.9", "ipapi") is None  # TTL 판정 그대로
        assert len(store.history("8.8.8.8", "rdap")) == 2  # 기존 행은 지우지 않는다
        assert sql(cache_path, "SELECT COUNT(*) FROM cache") == [(4,)]
        assert sql(cache_path, "PRAGMA user_version") == [(cache_module.SCHEMA_VERSION,)]
        assert sql(cache_path, "SELECT COUNT(*) FROM cache WHERE last_ts IS NULL") == [(0,)]

        backup = cache_path.with_name(cache_path.name + cache_module.BACKUP_SUFFIX)
        assert backup.exists() and mode(backup) == 0o600 and mode(cache_path) == 0o600
        assert [row[1] for row in sql(backup, "PRAGMA table_info(cache)")] == ["id", "ip", "source", "origin", "result_json", "ts"]
        assert sql(backup, "SELECT COUNT(*) FROM cache") == [(4,)]
        assert original != cache_path.read_bytes()

    def test_backup_is_made_once_and_never_overwritten(self, cache_path, clock):
        old_file(cache_path, [("8.8.8.8", "rdap", {"n": 1}, clock.now)])
        cache_module.Cache(str(cache_path), ttl=HOUR, clock=clock).recent(5)
        backup = cache_path.with_name(cache_path.name + cache_module.BACKUP_SUFFIX)
        saved = backup.read_bytes()
        again = cache_module.Cache(str(cache_path), ttl=HOUR, clock=clock)
        again.put("8.8.4.4", "rdap", passive({"n": 2}))
        assert backup.read_bytes() == saved

    def test_new_and_empty_files_need_no_backup(self, store, cache_path):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        assert not cache_path.with_name(cache_path.name + cache_module.BACKUP_SUFFIX).exists()

    def test_rows_written_by_an_old_version_are_picked_up_on_the_next_start(self, store, cache_path, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        # 형식을 올린 뒤에도 예전 버전의 앱이 잠시 같이 돌면서 넣은 행: last_ts 가 비어 있고 hosts 에도 없다.
        clock.now += 120
        sql(cache_path, "INSERT INTO cache (ip, source, origin, result_json, ts) VALUES ('1.1.1.1', 'rdap', 'passive', ?, ?)",
            json.dumps(passive({"n": 9})), clock.now - 60)
        assert store.get("1.1.1.1", "rdap")["data"] == {"n": 9}  # 지금도 읽힌다
        restarted = cache_module.Cache(str(cache_path), ttl=6 * HOUR, clock=clock)
        assert [item["ip"] for item in restarted.recent(5)] == ["1.1.1.1", "8.8.8.8"]

    def test_recent_reads_the_hosts_index_not_the_whole_cache(self, store, cache_path):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        source = (ROOT / "cache.py").read_text(encoding="utf-8")
        recent = source[source.index("    def recent(") : source.index("    def history(")]
        query = re.search(r'"(SELECT ip, last_ts FROM hosts[^"]*)"', recent).group(1)
        plan = " ".join(str(row[-1]) for row in sql(cache_path, "EXPLAIN QUERY PLAN " + query, 15))
        assert "hosts_recent" in plan and "cache" not in plan
        assert "GROUP BY ip" not in recent

    def test_prune_uses_last_seen_and_drops_hosts_without_snapshots(self, store, clock):
        store.put("8.8.8.8", "rdap", passive({"n": 1}))
        store.put("1.1.1.1", "rdap", passive({"n": 1}))
        clock.now += 40 * 86400
        store.put("8.8.8.8", "rdap", passive({"n": 1}))  # 같은 내용을 다시 확인 — 오래된 것이 아니다
        assert store.stats(30) == {"total": 2, "older": 1}
        assert store.prune(30) == 1
        assert [item["ip"] for item in store.recent(5)] == ["8.8.8.8"]
        assert store.get("8.8.8.8", "rdap") is not None


# ── 8. RDAP 리다이렉트 ───────────────────────────────────────────────
def redirect(location, status=302):
    return FakeResponse(status, headers={"Location": location})


class TestRdapRedirects:
    def test_nir_chain_is_followed(self, http):
        http.add(RDAP, redirect("https://rdap.arin.net/registry/ip/168.126.63.1"))
        http.add("https://rdap.arin.net/", redirect("https://rdap.apnic.net/ip/168.126.63.1", 303))
        http.add("https://rdap.apnic.net/", redirect("https://krnic.rdap.apnic.net/ip/168.126.63.1", 301))
        http.add("https://krnic.rdap.apnic.net/", FakeResponse(200, ARIN_BODY))
        result = sources.run("rdap", "168.126.63.1")
        assert result["ok"] is True and result["data"]["registry"] in ("ARIN", "KRNIC") and len(http.calls) == 4
        for _, kwargs in http.calls:
            assert kwargs["allow_redirects"] is False and kwargs["stream"] is True

    @pytest.mark.parametrize("location, reason", [
        ("https://evil.example/ip/8.8.8.8", "알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 (evil.example)"),
        ("https://rdap.arin.net.evil.example/x", "알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 (rdap.arin.net.evil.example)"),
        ("https://evilrdap.apnic.net/x", "알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 (evilrdap.apnic.net)"),
        ("https://rdap.arin.net:8443/x", "알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 (rdap.arin.net)"),
        ("https://user@rdap.arin.net/x", "알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 (rdap.arin.net)"),
        ("http://rdap.arin.net/registry/ip/8.8.8.8", "https 가 아닌 주소로 넘기는 리다이렉트는 따라가지 않음 (rdap.arin.net)"),
        ("//169.254.169.254/latest", "알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 (169.254.169.254)"),
        ("file:///etc/passwd", "https 가 아닌 주소로 넘기는 리다이렉트는 따라가지 않음 (알 수 없는 호스트)"),
        ("", "리다이렉트 주소가 없음"),
    ])
    def test_other_targets_are_refused_with_a_reason(self, http, location, reason):
        http.add(RDAP, redirect(location))
        result = sources.run("rdap", "8.8.8.8")
        assert result["ok"] is False and result["error"] == reason
        assert len(http.calls) == 1  # 따라가지 않았다

    def test_hostile_host_text_is_cleaned(self, http):
        http.add(RDAP, redirect("https://<script>alert(1)</script>.example/"))
        error = sources.run("rdap", "8.8.8.8")["error"]
        assert "<" not in error and ">" not in error

    def test_redirect_count_is_capped(self, http):
        http.add(RDAP, redirect("https://rdap.arin.net/registry/ip/8.8.8.8"))
        http.add("https://rdap.arin.net/", redirect("https://rdap.org/ip/8.8.8.8"))
        result = sources.run("rdap", "8.8.8.8")
        assert result["ok"] is False and "리다이렉트가 너무 많음" in result["error"]
        assert len(http.calls) == config.RDAP_MAX_REDIRECTS + 1

    def test_allow_list_matches_the_iana_bootstrap_registries(self):
        for host in ("rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net"):
            assert host in config.RDAP_ALLOWED_HOSTS
        assert all(host == host.lower() and "/" not in host for host in config.RDAP_ALLOWED_HOSTS)

    def test_oversized_body_is_cut_off(self, monkeypatch):
        class Big:
            status_code = 200
            headers = {}
            closed = False

            def iter_content(self, size):
                for _ in range(100):
                    yield b"x" * size

            def close(self):
                self.closed = True

        big = Big()
        monkeypatch.setattr(base.requests, "get", lambda url, **kwargs: big)
        with pytest.raises(base.SourceError, match="응답이 너무 큼"):
            base.fetch("https://rdap.org/ip/8.8.8.8", max_bytes=config.RDAP_MAX_BYTES)
        assert big.closed is True

    def test_body_within_the_limit_is_read_normally(self, monkeypatch):
        import requests

        response = requests.Response()
        response.status_code = 200
        response.raw = __import__("io").BytesIO(json.dumps(ARIN_BODY).encode())
        monkeypatch.setattr(base.requests, "get", lambda url, **kwargs: response)
        assert base.fetch("https://rdap.org/ip/8.8.8.8", max_bytes=config.RDAP_MAX_BYTES).json() == ARIN_BODY


# ── 3. 다른 사이트의 링크로는 자동 조회하지 않는다 ───────────────────
class TestExternalEntry:
    @pytest.mark.parametrize("site, entry", [
        ("none", "direct"), ("same-origin", "direct"), ("cross-site", "external"), ("same-site", "external"),
        (None, "external"), ("CROSS-SITE", "external"), ("bogus", "external"),
    ])
    def test_server_marks_how_the_page_was_entered(self, client, site, entry):
        headers = {} if site is None else {"Sec-Fetch-Site": site}
        response = client.get("/?ip=1.1.1.1,8.8.8.8", base_url=BASE_URL, headers=headers)
        assert response.status_code == 200
        assert f'<meta name="ipscope-entry" content="{entry}">' in response.get_data(as_text=True)

    def _play(self, entry):
        if NODE is None:
            pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
        done = subprocess.run([NODE, str(ROOT / "tests" / "entry_scenarios.js"), entry], capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)

    def test_external_entry_only_fills_the_input(self):
        played = self._play("external")
        opened = played["opened"]
        assert opened["lookups"] == 0 and opened["input"] == "10.0.0.1, 10.0.0.2"
        assert opened["noteHidden"] is False and "외부 링크로 들어왔습니다" in opened["note"] and "조회" in opened["note"]
        assert (opened["welcome"], opened["batch"], opened["results"]) == (True, False, False)
        # 사람이 "조회"를 누르면 평소처럼 조회하고 안내는 사라진다.
        assert played["submitted"]["lookups"] > 0 and played["submitted"]["batch"] is True and played["submitted"]["noteHidden"] is True
        # 이 앱 안에서의 뒤로·앞으로 가기는 그대로 조회한다.
        assert played["popstate"]["asked"] > 0 and played["popstate"]["results"] is True

    def test_direct_entry_still_looks_up_automatically(self):
        played = self._play("direct")
        assert played["opened"]["lookups"] > 0 and played["opened"]["batch"] is True and played["opened"]["noteHidden"] is True

    def test_no_inline_script_is_used_to_pass_the_flag(self, client):
        page = client.get("/", base_url=BASE_URL).get_data(as_text=True)
        assert "<script>" not in page and page.count("<script") == 2


# ── 9. 접속 확인 (선택) ──────────────────────────────────────────────
class TestAccessGate:
    @pytest.fixture()
    def gated(self, log_file, scan_manager):
        return create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=scan_manager, use_cache=False, access_gate=True)

    def code(self, capsys):
        return re.findall(r"/enter\?code=(\S+)", capsys.readouterr().out)

    def test_off_by_default(self, client, app):
        assert config.ACCESS_GATE is False and app.extensions["ipscope_gate"] is None
        assert client.get("/enter?code=x", base_url=BASE_URL).status_code == 404
        assert TEST_TOKEN in client.get("/", base_url=BASE_URL).get_data(as_text=True)

    def test_without_cookie_there_is_no_token_and_no_api(self, gated, capsys):
        stranger = gated.test_client()
        page = stranger.get("/", base_url=BASE_URL)
        assert page.status_code == 403 and TEST_TOKEN not in page.get_data(as_text=True)
        assert page.headers["Cache-Control"] == "no-store"
        for path in ("/api/config", "/api/recent"):
            assert stranger.get(path, base_url=BASE_URL, headers={config.TOKEN_HEADER: TEST_TOKEN}).status_code == 403
        scan = stranger.post("/api/scan", base_url=BASE_URL, headers={config.TOKEN_HEADER: TEST_TOKEN}, json={"ip": "10.0.0.1", "scope": "common", "confirm": True})
        assert scan.status_code == 403
        assert len(self.code(capsys)) == 1  # 접속 주소는 앱의 콘솔에만 찍힌다

    def test_one_time_address_becomes_a_strict_httponly_cookie(self, gated, capsys):
        owner = gated.test_client()
        owner.get("/", base_url=BASE_URL)
        (code,) = self.code(capsys)
        assert owner.get("/enter?code=wrong", base_url=BASE_URL).status_code == 403
        entered = owner.get(f"/enter?code={code}", base_url=BASE_URL)
        assert entered.status_code == 303 and entered.headers["Location"] == "/"
        cookie = entered.headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and code not in cookie
        page = owner.get("/", base_url=BASE_URL)
        assert page.status_code == 200 and TEST_TOKEN in page.get_data(as_text=True)
        assert owner.get("/api/config", base_url=BASE_URL, headers={config.TOKEN_HEADER: TEST_TOKEN}).status_code == 200

        # 같은 주소를 다른 브라우저가 다시 쓰면 통하지 않는다.
        other = gated.test_client()
        assert other.get(f"/enter?code={code}", base_url=BASE_URL).status_code == 403
        assert other.get("/", base_url=BASE_URL).status_code == 403
        assert other.get("/", base_url=BASE_URL, headers={"Cookie": f"ipscope_session_{TEST_PORT}=guess"}).status_code == 403

    def test_a_new_address_is_printed_only_once_per_code(self, gated, capsys):
        stranger = gated.test_client()
        for _ in range(3):
            stranger.get("/", base_url=BASE_URL)
        assert len(self.code(capsys)) == 1

    def test_host_check_still_comes_first(self, gated):
        assert gated.test_client().get("/enter?code=x", base_url="http://evil.example").status_code == 403

    def test_readme_tells_shared_pcs_to_turn_it_on(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "IPSCOPE_ACCESS_GATE" in readme and "여러 사람이 쓰는 PC" in readme
        assert "IPSCOPE_ACCESS_GATE" in (ROOT / ".env.example").read_text(encoding="utf-8")


# ── 2. TLS 1.3 미지원 경고 ───────────────────────────────────────────
class TestTls13Notice:
    def test_config_reports_tls13_support(self, call):
        import ssl

        assert call("GET", "/api/config").get_json()["tls13"] is bool(ssl.HAS_TLSv1_3)

    def test_board_and_console_warn_when_unsupported(self):
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        assert "config.tls13 === false" in script and '"tls13", "TLS 1.3"' in script
        app_source = (ROOT / "app.py").read_text(encoding="utf-8")
        assert "if not ssl.HAS_TLSv1_3:" in app_source and "TLS 1.3 을 지원하지 않습니다" in app_source

    def test_readme_asks_for_python_312(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "3.12" in readme and "TLS 1.3" in readme
