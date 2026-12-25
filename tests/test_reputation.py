"""평판 소스 VirusTotal · AbuseIPDB (스펙 4.1.4, 4.1.5). 외부 API는 모의 응답으로 대신한다.

키 값이 응답·로그·에러·캐시 파일 어디에도 나오지 않는지를 함께 본다.
"""
import json
import logging
import re

import pytest
import requests

import cache as cache_module
import config
import ratelimit
import sources
from conftest import ROOT, TEST_TOKEN, FakeResponse
from sources import abuseipdb, base, virustotal
from test_sources import assert_common_fields

VT = "https://www.virustotal.com/api/v3/ip_addresses/"
ABUSE = "https://api.abuseipdb.com/api/v2/check"
VT_KEY = "vt-FAKE-KEY-0123456789abcdef0123456789abcdef"
ABUSE_KEY = "abuse-FAKE-KEY-fedcba9876543210fedcba9876543210"

VT_BODY = {
    "data": {
        "id": "8.8.8.8",
        "type": "ip_address",
        "attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 30, "timeout": 1},
            "last_analysis_date": 1796000000,
            "reputation": -12,
            "total_votes": {"harmless": 5, "malicious": 7},
            "as_owner": "GOOGLE",
            "asn": 15169,
            "country": "US",
            "network": "8.8.8.0/24",
            "tags": ["suspicious-udp"],
            "last_analysis_results": {"Engine": {"category": "malicious", "result": "malware"}},
            "whois": "long text",
        },
        "relationships": {
            "resolutions": {
                "data": [{"type": "resolution", "id": "8.8.8.8dns.google"}] * 10,
                "meta": {"count": 200, "cursor": "abc"},
                "links": {"next": "https://www.virustotal.com/next"},
            },
            "communicating_files": {
                "data": [{"type": "file", "id": "aa"}] * 10,
                "meta": {"cursor": "abc"},
            },
        },
    }
}

ABUSE_BODY = {
    "data": {
        "ipAddress": "8.8.8.8",
        "isPublic": True,
        "ipVersion": 4,
        "isWhitelisted": True,
        "abuseConfidenceScore": 37,
        "countryCode": "US",
        "usageType": "Content Delivery Network",
        "isp": "Google LLC",
        "domain": "Google.com",
        "hostnames": ["dns.google"],
        "isTor": False,
        "totalReports": 42,
        "numDistinctUsers": 17,
        "lastReportedAt": "2026-12-13T10:00:00+00:00",
    }
}


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture()
def keys(monkeypatch):
    monkeypatch.setitem(config.API_KEYS, "virustotal", VT_KEY)
    monkeypatch.setitem(config.API_KEYS, "abuseipdb", ABUSE_KEY)


@pytest.fixture()
def lookup(call):
    def _lookup(name, ip, **extra):
        return call("POST", f"/api/source/{name}", json=dict({"ip": ip}, **extra))

    return _lookup


def public_ips(count):
    return [f"9.9.{index // 250}.{index % 250 + 1}" for index in range(count)]


def no_secret(text):
    assert VT_KEY not in text and ABUSE_KEY not in text
    return True


# ── 키가 없을 때: 딥링크로 대체 ──────────────────────────────────────
class TestNoKey:
    @pytest.mark.parametrize(
        "name,link",
        [
            ("virustotal", "https://www.virustotal.com/gui/ip-address/8.8.8.8"),
            ("abuseipdb", "https://www.abuseipdb.com/check/8.8.8.8"),
        ],
    )
    def test_skipped_with_deeplink_and_no_request(self, http, name, link):
        result = sources.run(name, "8.8.8.8")
        assert_common_fields(result, ok=False)
        assert result["skipped"] == "no_api_key" and result["deeplink"] == link
        assert "error" not in result and http.calls == []
        # 모듈을 직접 불러도 같다.
        assert sources.REGISTRY[name]("8.8.8.8")["deeplink"] == link

    def test_ipv6_deeplink_is_url_encoded(self, http):
        result = sources.run("abuseipdb", "2001:4860:4860::8888")
        assert result["deeplink"] == "https://www.abuseipdb.com/check/2001%3A4860%3A4860%3A%3A8888"

    def test_only_the_service_with_a_key_is_enabled(self, monkeypatch, call):
        assert not {"virustotal", "abuseipdb"} & set(sources.enabled())
        monkeypatch.setitem(config.API_KEYS, "abuseipdb", ABUSE_KEY)
        body = call("GET", "/api/config").get_json()
        assert "abuseipdb" in body["sources"] and "virustotal" not in body["sources"]
        assert body["keys"] == {"virustotal": False, "abuseipdb": True, "greynoise": False}

    def test_no_key_does_not_use_limit_or_cache(self, monkeypatch, http, tmp_path):
        limiter = ratelimit.RateLimiter({"virustotal": ((1, 60),)})
        monkeypatch.setattr(sources, "limiter", limiter)
        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        for _ in range(5):
            assert sources.run("virustotal", "8.8.8.8", cache=store)["skipped"] == "no_api_key"
        assert limiter.acquire("virustotal") == 0
        assert store.history("8.8.8.8", "virustotal") == []

    def test_removed_key_does_not_serve_old_cache(self, monkeypatch, http, tmp_path, keys):
        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        http.add(VT, FakeResponse(200, VT_BODY))
        assert sources.run("virustotal", "8.8.8.8", cache=store)["ok"] is True
        monkeypatch.setitem(config.API_KEYS, "virustotal", "")
        assert sources.run("virustotal", "8.8.8.8", cache=store)["skipped"] == "no_api_key"

    def test_private_ip_is_skipped_before_key_check(self, http, keys):
        result = sources.run("virustotal", "10.0.0.1")
        assert result["skipped"] == "private_ip" and http.calls == []

    def test_greynoise_is_still_a_deeplink_only(self, call, keys):
        assert "greynoise" not in sources.REGISTRY
        body = call("GET", "/api/config").get_json()
        assert "greynoise" not in body["sources"]
        assert [link["name"] for link in body["deeplinks"]] == ["virustotal", "abuseipdb", "greynoise"]


# ── VirusTotal ───────────────────────────────────────────────────────
class TestVirusTotal:
    def test_success(self, http, keys):
        http.add(VT, FakeResponse(200, VT_BODY))
        result = sources.run("virustotal", "8.8.8.8")
        assert_common_fields(result, ok=True)
        data = result["data"]
        assert (data["malicious"], data["suspicious"], data["harmless"], data["undetected"]) == (2, 1, 60, 30)
        assert data["engines"] == 94 and data["found"] is True and data["analyzed"] is True
        assert data["reputation"] == -12
        assert (data["votes_harmless"], data["votes_malicious"]) == (5, 7)
        assert (data["asn"], data["as_owner"], data["country"], data["network"]) == ("AS15169", "GOOGLE", "US", "8.8.8.0/24")
        assert data["last_analysis_at"] == "2026-11-30T00:53:20Z"
        assert data["tags"] == ["suspicious-udp"]
        assert (data["related_domains"], data["related_domains_more"]) == (200, False)  # meta.count 가 있으면 전체 건수
        assert (data["related_files"], data["related_files_more"]) == (10, True)  # 없으면 첫 쪽 개수 + "그 이상"
        assert data["link"] == "https://www.virustotal.com/gui/ip-address/8.8.8.8"
        assert {"type": "asn", "value": "AS15169"} in result["indicators"]
        assert {"type": "cidr", "value": "8.8.8.0/24"} in result["indicators"]
        assert "last_analysis_results" not in data and "whois" not in data

    def test_request_shape(self, http, keys):
        http.add(VT, FakeResponse(200, VT_BODY))
        sources.run("virustotal", "8.8.8.8")
        (url, kwargs), = http.calls
        assert url == "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8?relationships=resolutions,communicating_files"
        assert kwargs["headers"]["x-apikey"] == VT_KEY
        assert VT_KEY not in url  # 키는 헤더로만 나간다
        assert kwargs["timeout"] == config.API_TIMEOUT and kwargs["allow_redirects"] is False

    def test_404_means_no_record(self, http, keys):
        http.add(VT, FakeResponse(404, {"error": {"code": "NotFoundError", "message": "not found"}}))
        result = sources.run("virustotal", "8.8.8.8")
        assert result["ok"] is True and result["data"]["found"] is False
        assert result["data"]["engines"] == 0 and result["indicators"] == []

    def test_missing_optional_fields(self, http, keys):
        http.add(VT, FakeResponse(200, {"data": {"attributes": {}}}))
        data = sources.run("virustotal", "8.8.8.8")["data"]
        assert data["found"] is True and data["analyzed"] is False and data["engines"] == 0
        assert data["related_domains"] is None and data["related_files"] is None
        assert data["asn"] is None and data["reputation"] is None

    def test_unexpected_types_are_dropped(self, http, keys):
        body = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": "3", "suspicious": -1, "harmless": True, "undetected": 4},
                    "asn": "15169",
                    "as_owner": {"x": 1},
                    "tags": "tag",
                    "reputation": "bad",
                    "last_analysis_date": "yesterday",
                    "total_votes": [],
                },
                "relationships": {"resolutions": {"data": "nope"}, "communicating_files": []},
            }
        }
        http.add(VT, FakeResponse(200, body))
        data = sources.run("virustotal", "8.8.8.8")["data"]
        assert (data["malicious"], data["suspicious"], data["harmless"], data["undetected"]) == (0, 0, 0, 4)
        assert data["asn"] is None and data["as_owner"] is None and data["tags"] == []
        assert data["reputation"] is None and data["last_analysis_at"] is None
        assert data["related_domains"] is None and data["related_files"] is None

    @pytest.mark.parametrize("body", [{}, {"data": []}, {"data": {"attributes": "x"}}, [1, 2]])
    def test_wrong_shape_is_an_error(self, http, keys, body):
        http.add(VT, FakeResponse(200, body))
        result = sources.run("virustotal", "8.8.8.8")
        assert result["ok"] is False and "형식" in result["error"]

    @pytest.mark.parametrize("status", [401, 403])
    def test_rejected_key(self, http, keys, status):
        http.add(VT, FakeResponse(status, {"error": {"code": "WrongCredentialsError", "message": f"bad key {VT_KEY}"}}))
        result = sources.run("virustotal", "8.8.8.8")
        assert result == dict(result, ok=False, error=f"API 키가 거부됨 (HTTP {status})")
        assert no_secret(json.dumps(result))

    def test_429_backs_off_without_more_requests(self, http, keys):
        http.add(VT, FakeResponse(429, {"error": {"code": "QuotaExceededError", "message": "Quota exceeded"}}))
        first = sources.run("virustotal", "8.8.8.8")
        assert first["ok"] is False and first["retry_after"] == config.VIRUSTOTAL_BACKOFF
        second = sources.run("virustotal", "1.1.1.1")
        assert 0 < second["retry_after"] <= config.VIRUSTOTAL_BACKOFF
        assert len(http.calls) == 1  # 쉬는 동안에는 나가지 않는다

    def test_ipv6(self, http, keys):
        http.add(VT, FakeResponse(200, VT_BODY))
        sources.run("virustotal", "2001:4860:4860::8888")
        assert http.urls[0].startswith(VT + "2001:4860:4860::8888?")


# ── AbuseIPDB ────────────────────────────────────────────────────────
class TestAbuseIpdb:
    def test_success(self, http, keys):
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY, headers={"X-RateLimit-Remaining": "900"}))
        result = sources.run("abuseipdb", "8.8.8.8")
        assert_common_fields(result, ok=True)
        data = result["data"]
        assert (data["score"], data["reports"], data["distinct_users"]) == (37, 42, 17)
        assert (data["country_code"], data["usage_type"]) == ("US", "Content Delivery Network")
        assert (data["isp"], data["domain"], data["hostnames"]) == ("Google LLC", "Google.com", ["dns.google"])
        assert data["is_whitelisted"] is True and data["is_tor"] is False
        assert data["max_age_days"] == 90 and data["last_reported_at"] == "2026-12-13T10:00:00+00:00"
        assert data["link"] == "https://www.abuseipdb.com/check/8.8.8.8"
        assert result["indicators"] == [
            {"type": "domain", "value": "google.com"},
            {"type": "domain", "value": "dns.google"},
        ]

    def test_request_shape(self, http, keys):
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY))
        sources.run("abuseipdb", "8.8.8.8")
        (url, kwargs), = http.calls
        assert url == "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90"
        assert kwargs["headers"]["Key"] == ABUSE_KEY and kwargs["headers"]["Accept"] == "application/json"
        assert ABUSE_KEY not in url and "key=" not in url.lower()
        assert kwargs["allow_redirects"] is False

    def test_ipv6_is_url_encoded(self, http, keys):
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY))
        sources.run("abuseipdb", "2001:4860:4860::8888")
        assert "ipAddress=2001%3A4860%3A4860%3A%3A8888&" in http.urls[0]

    def test_nulls_and_missing_fields(self, http, keys):
        body = {"data": {"abuseConfidenceScore": 0, "isWhitelisted": None, "countryCode": None, "lastReportedAt": None}}
        http.add(ABUSE, FakeResponse(200, body))
        data = sources.run("abuseipdb", "8.8.8.8")["data"]
        assert data["score"] == 0 and data["reports"] == 0
        assert data["is_whitelisted"] is None and data["country_code"] is None and data["last_reported_at"] is None
        assert data["hostnames"] == [] and data["distinct_users"] is None

    @pytest.mark.parametrize(
        "body",
        [{}, {"data": []}, {"data": {}}, {"data": {"abuseConfidenceScore": "100"}}, {"data": {"abuseConfidenceScore": 101}}],
    )
    def test_wrong_shape_is_an_error(self, http, keys, body):
        http.add(ABUSE, FakeResponse(200, body))
        result = sources.run("abuseipdb", "8.8.8.8")
        assert result["ok"] is False and "형식" in result["error"]

    def test_rejected_key(self, http, keys):
        http.add(ABUSE, FakeResponse(401, {"errors": [{"detail": f"Authentication failed for {ABUSE_KEY}", "status": 401}]}))
        result = sources.run("abuseipdb", "8.8.8.8")
        assert result["error"] == "API 키가 거부됨 (HTTP 401)" and no_secret(json.dumps(result))

    def test_422_is_a_fixed_message(self, http, keys):
        http.add(ABUSE, FakeResponse(422, {"errors": [{"detail": "The ip address must be valid", "status": 422}]}))
        assert sources.run("abuseipdb", "8.8.8.8")["error"] == "HTTP 422"

    def test_429_uses_retry_after_and_stops_calling(self, http, keys):
        http.add(ABUSE, FakeResponse(429, {"errors": [{"detail": "Daily rate limit", "status": 429}]}, headers={"Retry-After": "29052"}))
        first = sources.run("abuseipdb", "8.8.8.8")
        assert first["ok"] is False and first["retry_after"] == 29052
        second = sources.run("abuseipdb", "1.1.1.1")
        assert 29000 < second["retry_after"] <= 29053 and len(http.calls) == 1

    def test_429_without_header_uses_default(self, http, keys):
        http.add(ABUSE, FakeResponse(429, {}, headers={"Retry-After": "soon"}))
        assert sources.run("abuseipdb", "8.8.8.8")["retry_after"] == config.ABUSEIPDB_BACKOFF

    def test_zero_remaining_blocks_the_next_call(self, http, keys):
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY, headers={"X-RateLimit-Remaining": "0"}))
        assert sources.run("abuseipdb", "8.8.8.8")["ok"] is True
        assert sources.run("abuseipdb", "1.1.1.1")["retry_after"] > 0 and len(http.calls) == 1


# ── 공통 에러 처리 ───────────────────────────────────────────────────
@pytest.mark.parametrize("name,prefix", [("virustotal", VT), ("abuseipdb", ABUSE)])
class TestFailures:
    @pytest.mark.parametrize(
        "exception,message",
        [
            (requests.Timeout("timed out; headers={'x-apikey': '%s', 'Key': '%s'}" % (VT_KEY, ABUSE_KEY)), "시간 초과"),
            (requests.ConnectionError(f"refused {VT_KEY} {ABUSE_KEY}"), "연결 실패"),
            (requests.RequestException(f"boom {VT_KEY} {ABUSE_KEY}"), "요청 실패"),
        ],
    )
    def test_network_errors_become_fixed_messages(self, http, keys, name, prefix, exception, message):
        http.add(prefix, exception)
        result = sources.run(name, "8.8.8.8")
        assert result["ok"] is False and result["error"] == message and no_secret(json.dumps(result))

    def test_non_json_and_server_error(self, http, keys, name, prefix):
        http.add(prefix, FakeResponse(200, FakeResponse.NOT_JSON))
        assert "JSON" in sources.run(name, "8.8.8.8")["error"]
        http.add(prefix, FakeResponse(503))
        assert sources.run(name, "8.8.8.8")["error"] == "HTTP 503"

    def test_crash_inside_module_is_contained(self, http, keys, name, prefix):
        def explode(url, kwargs):
            raise RuntimeError(f"unexpected {kwargs['headers']}")

        http.add(prefix, explode)
        result = sources.run(name, "8.8.8.8")
        assert result["error"] == "내부 오류" and no_secret(json.dumps(result))


# ── 키 값이 어디에도 나오지 않는다 ───────────────────────────────────
def echoing(body, key):
    """응답 본문 곳곳에 키를 되돌려 보내는 (악의적이거나 고장 난) 서비스."""
    text = json.dumps(body).replace("GOOGLE", f"GOOGLE {key}").replace("Google LLC", f"Google {key}")
    return json.loads(text)


class TestKeyNeverLeaks:
    @pytest.fixture()
    def cached_app(self, log_file, scan_manager, tmp_path):
        from app import create_app
        from conftest import TEST_PORT

        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        return create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=scan_manager, cache=store)

    def test_responses_log_and_cache_file_are_clean(self, http, keys, cached_app, log_file, tmp_path, caplog):
        from conftest import BASE_URL

        caplog.set_level(logging.DEBUG)
        client = cached_app.test_client()
        headers = {config.TOKEN_HEADER: TEST_TOKEN}
        http.add(VT, FakeResponse(200, echoing(VT_BODY, VT_KEY)))
        http.add(ABUSE, FakeResponse(200, echoing(ABUSE_BODY, ABUSE_KEY)))
        seen = [client.get("/api/config", base_url=BASE_URL, headers=headers).get_data(as_text=True)]
        for name in ("virustotal", "abuseipdb"):
            for _ in range(2):  # 두 번째는 캐시에서 나온다
                response = client.post(f"/api/source/{name}", base_url=BASE_URL, headers=headers, json={"ip": "8.8.8.8"})
                assert response.status_code == 200 and response.get_json()["ok"] is True
                seen.append(response.get_data(as_text=True))
        assert "[가려짐]" in json.loads(seen[1])["data"]["as_owner"]  # 서비스가 되돌려 보낸 키는 가려져서 나온다
        http.add(VT, FakeResponse(401, {"error": {"message": VT_KEY}}))
        http.add(ABUSE, FakeResponse(500, {"errors": [{"detail": ABUSE_KEY}]}))
        for name in ("virustotal", "abuseipdb"):
            response = client.post(f"/api/source/{name}", base_url=BASE_URL, headers=headers, json={"ip": "1.1.1.1"})
            assert response.get_json()["ok"] is False
            seen.append(response.get_data(as_text=True))
        seen.append(client.get("/", base_url=BASE_URL).get_data(as_text=True))

        assert all(no_secret(text) for text in seen)
        assert no_secret(log_file.read_text(encoding="utf-8")) and "source=virustotal" in log_file.read_text(encoding="utf-8")
        assert no_secret(caplog.text)
        assert no_secret((tmp_path / "cache.sqlite").read_bytes().decode("utf-8", "replace"))

    def test_scrub_covers_nested_values_and_keys(self):
        dirty = {"a": [f"x{VT_KEY}y", {VT_KEY: 1, "n": 5, "b": None}], "ok": True}
        clean = base.scrub(dirty, [VT_KEY, ""])
        assert no_secret(json.dumps(clean)) and clean["a"][1]["n"] == 5 and clean["ok"] is True
        assert base.scrub(dirty, ["", ""]) is dirty

    def test_modules_never_put_the_key_in_a_url_or_message(self):
        for name in ("virustotal.py", "abuseipdb.py"):
            source = (ROOT / "sources" / name).read_text(encoding="utf-8")
            assert "print(" not in source and "logging" not in source
            # 키 변수는 헤더 dict 와 "키 없음" 검사, 두 곳에서만 쓰인다.
            uses = [line.strip() for line in source.splitlines() if re.search(r"\bkey\b(?! = )", line.split("#")[0])]
            assert all(line.startswith(("if not key", "response = base.fetch(url, headers=")) for line in uses), uses

    def test_rate_limit_state_file_holds_only_names_and_times(self, tmp_path, keys, http, monkeypatch):
        path = tmp_path / "ratelimit.json"
        monkeypatch.setattr(sources, "limiter", ratelimit.RateLimiter(config.RATE_LIMITS, state_file=str(path)))
        http.add(VT, FakeResponse(200, VT_BODY))
        sources.run("virustotal", "8.8.8.8")
        stored = json.loads(path.read_text(encoding="utf-8"))
        assert list(stored) == ["virustotal"] and all(type(s) is float for s in stored["virustotal"])
        assert "8.8.8.8" not in path.read_text(encoding="utf-8") and no_secret(path.read_text(encoding="utf-8"))

    def test_secret_files_are_gitignored(self):
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
        assert ".env" in ignored and "ratelimit.json" in ignored


# ── 요청 한도 (분당 4회 · 하루 500회 / 하루 1,000회) ─────────────────
class TestLimits:
    @pytest.fixture()
    def clocks(self, monkeypatch, tmp_path):
        mono, wall = Clock(1000.0), Clock(1_800_000_000.0)
        self.state = tmp_path / "ratelimit.json"

        def make():
            limiter = ratelimit.RateLimiter(config.RATE_LIMITS, clock=mono, state_file=str(self.state), wall_clock=wall)
            monkeypatch.setattr(sources, "limiter", limiter)
            return limiter

        self.make = make
        make()

        def advance(seconds):
            mono.now += seconds
            wall.now += seconds

        return advance

    def test_configured_limits_stay_under_published_ones(self):
        (per_min, minute), (per_day, day) = ratelimit.windows(config.RATE_LIMITS["virustotal"])
        assert per_min <= 4 and minute >= 60 and per_day < 500 and day == 86400
        ((per_day, day),) = ratelimit.windows(config.RATE_LIMITS["abuseipdb"])
        assert per_day < 1000 and day == 86400
        assert ratelimit.windows((40, 60)) == [(40, 60)]

    def test_batch_of_50_ips_sends_only_4_to_virustotal_per_minute(self, clocks, http, keys):
        http.add(VT, FakeResponse(200, VT_BODY))
        results = [sources.run("virustotal", ip) for ip in public_ips(50)]
        assert len(http.calls) == 4
        assert [r["ok"] for r in results] == [True] * 4 + [False] * 46
        assert results[4]["retry_after"] == 65 and "요청 한도" in results[4]["error"]

    def test_waiting_as_the_batch_ui_does_never_exceeds_4_per_minute(self, clocks, http, keys):
        times = []
        http.add(VT, lambda url, kwargs: times.append(sources.limiter._clock()) or FakeResponse(200, VT_BODY))
        for ip in public_ips(30):
            while True:
                result = sources.run("virustotal", ip)
                if result.get("retry_after"):
                    clocks(result["retry_after"])
                    continue
                assert result["ok"] is True
                clocks(0.2)
                break
        assert len(times) == 30
        for start in times:  # 어느 60초 구간에도 4번을 넘지 않는다
            assert sum(1 for t in times if start <= t < start + 60) <= 4

    def test_virustotal_daily_cap(self, clocks, http, keys):
        http.add(VT, FakeResponse(200, VT_BODY))
        sent = 0
        for index, ip in enumerate(public_ips(600)):
            result = sources.run("virustotal", ip)
            sent += result["ok"]
            if result.get("retry_after", 0) > 3600:
                break
            clocks(20)  # 분당 3회 속도로 계속 조회
        assert sent == len(http.calls) == 480 < 500
        assert result["retry_after"] > 3600 and sources.limiter.remaining("virustotal") == 0
        clocks(86400)
        assert sources.run("virustotal", "9.9.9.9")["ok"] is True

    def test_abuseipdb_daily_cap(self, clocks, http, keys):
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY))
        results = [sources.run("abuseipdb", ip) for ip in public_ips(1100)]
        assert len(http.calls) == 950 < 1000
        assert sum(r["ok"] for r in results) == 950 and results[-1]["retry_after"] == 86400

    def test_daily_count_survives_restart(self, clocks, http, keys):
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY))
        for ip in public_ips(950):
            sources.run("abuseipdb", ip)
        clocks(3600)
        self.make()  # 앱을 껐다 켠 것과 같다: 새 limiter 가 파일에서 이어서 센다
        result = sources.run("abuseipdb", "9.9.9.9")
        assert result["ok"] is False and result["retry_after"] == 86400 - 3600
        assert len(http.calls) == 950

    def test_broken_state_file_does_not_break_lookups(self, clocks, http, keys):
        self.state.write_text("{not json", encoding="utf-8")
        self.make()
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY))
        assert sources.run("abuseipdb", "8.8.8.8")["ok"] is True

    def test_cache_hits_and_no_key_do_not_use_the_limit(self, clocks, http, keys, tmp_path):
        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        http.add(VT, FakeResponse(200, VT_BODY))
        results = [sources.run("virustotal", "8.8.8.8", cache=store) for _ in range(20)]
        assert len(http.calls) == 1 and [r["cached"] for r in results] == [False] + [True] * 19
        assert sources.limiter.remaining("virustotal") == 479

    def test_refresh_counts_against_the_limit(self, clocks, http, keys, tmp_path):
        store = cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=3600)
        http.add(VT, FakeResponse(200, VT_BODY))
        results = [sources.run("virustotal", "8.8.8.8", cache=store, refresh=True) for _ in range(6)]
        assert len(http.calls) == 4 and results[5]["retry_after"] > 0

    def test_api_reports_remaining_quota(self, clocks, http, keys, call):
        http.add(VT, FakeResponse(200, VT_BODY))
        sources.run("virustotal", "8.8.8.8")
        assert call("GET", "/api/config").get_json()["quota"] == {"virustotal": 479, "abuseipdb": 950}


# ── API · 화면 ───────────────────────────────────────────────────────
class TestApiAndUi:
    def test_endpoint_returns_inline_numbers(self, lookup, http, keys, log_file):
        http.add(VT, FakeResponse(200, VT_BODY))
        http.add(ABUSE, FakeResponse(200, ABUSE_BODY))
        vt = lookup("virustotal", "8.8.8.8").get_json()
        abuse = lookup("abuseipdb", "8.8.8.8").get_json()
        assert (vt["source"], vt["data"]["malicious"], vt["origin"]) == ("virustotal", 2, "passive")
        assert (abuse["source"], abuse["data"]["score"]) == ("abuseipdb", 37)
        log = log_file.read_text(encoding="utf-8")
        assert "source=virustotal" in log and "source=abuseipdb" in log and no_secret(log)

    def test_endpoint_without_key_gives_deeplink(self, lookup, http):
        body = lookup("virustotal", "8.8.8.8").get_json()
        assert body["skipped"] == "no_api_key" and body["deeplink"].startswith("https://www.virustotal.com/gui/")
        assert http.calls == []

    def test_frontend_renders_reputation_inline_and_in_summary(self):
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        assert 'const REPUTATION_SOURCES = ["virustotal", "abuseipdb"]' in script
        assert "function reputationBadges(" in script and "reputationBadges(" in script.split("function renderSummary()")[1]
        assert "평판: 외부 링크로 확인" in script  # 키가 하나도 없을 때의 뱃지는 그대로
        assert "innerHTML" not in script
        # 하루 한도처럼 오래 기다려야 하는 경우, 일괄 조회가 무한정 재시도하지 않는다.
        assert "seconds <= MAX_WAIT_S" in (ROOT / "static" / "retry.js").read_text(encoding="utf-8")
