"""패시브 소스 모듈 테스트 (스펙 4.1.1~4.1.3). 외부 API는 모의 응답으로 대신한다."""
import pytest
import requests

import config
import indicators
import sources
from conftest import FakeResponse
from sources import base, internetdb, ipapi, rdap

INTERNETDB = "https://internetdb.shodan.io/"
RDAP = "https://rdap.org/ip/"
IPAPI = "http://ip-api.com/json/"

ARIN_BODY = {
    "handle": "NET-8-8-8-0-2",
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "ipVersion": "v4",
    "name": "GOGL",
    "type": "DIRECT ALLOCATION",
    "parentHandle": "NET-8-0-0-0-0",
    "port43": "whois.arin.net",
    "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
    "events": [
        {"eventAction": "last changed", "eventDate": "2023-12-28T17:24:56-05:00"},
        {"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"},
    ],
    "entities": [
        {
            "handle": "GOGL",
            "roles": ["registrant"],
            "vcardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"], ["kind", {}, "text", "org"]],
            ],
        }
    ],
}

RIPE_BODY = {
    "handle": "193.0.0.0 - 193.0.7.255",
    "startAddress": "193.0.0.0",
    "endAddress": "193.0.7.255",
    "name": "RIPE-NCC",
    "country": "NL",
    "entities": [
        {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse desk"]]]},
        {"roles": ["administrative"], "vcardArray": ["vcard", [["fn", {}, "text", "RIPE NCC Operations"]]]},
    ],
}

IPAPI_BODY = {
    "status": "success",
    "country": "United States",
    "city": "Ashburn",
    "isp": "Google LLC",
    "org": "Google Public DNS",
    "as": "AS15169 Google LLC",
    "asname": "GOOGLE",
    "reverse": "dns.google",
    "hosting": True,
    "proxy": False,
    "query": "8.8.8.8",
}


def assert_common_fields(result, ok):
    """모든 소스 응답이 지켜야 하는 공통 형식 (스펙 4장, 13.2)."""
    assert result["ok"] is ok
    assert result["origin"] == "passive"
    assert result["cached"] is False
    assert isinstance(result["indicators"], list)
    for indicator in result["indicators"]:
        assert set(indicator) == {"type", "value"}
        assert indicator["type"] in indicators.TYPES
    assert result["fetched_at"].endswith("Z")


class TestRegistry:
    def test_registry_has_exactly_the_implemented_sources(self):
        assert set(sources.REGISTRY) == {"internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"}
        assert all(callable(fn) for fn in sources.REGISTRY.values())

    def test_enabled_hides_ipapi_when_disabled(self, monkeypatch):
        assert sources.enabled() == ["internetdb", "rdap", "ipapi", "dnsbl"]
        monkeypatch.setattr(config, "ENABLE_IPAPI", False)
        assert sources.enabled() == ["internetdb", "rdap", "dnsbl"]

    def test_run_rejects_unknown_name_and_bad_ip(self):
        with pytest.raises(KeyError):
            sources.run("nope", "8.8.8.8")
        with pytest.raises(ValueError):
            sources.run("internetdb", "example.com")

    def test_run_adds_source_ip_and_class(self, http):
        http.add(INTERNETDB, FakeResponse(404))
        result = sources.run("internetdb", "8.8.8.8")
        assert (result["source"], result["ip"], result["ip_class"]) == ("internetdb", "8.8.8.8", "public")

    @pytest.mark.parametrize(
        "ip, ip_class, reason",
        [
            ("10.0.0.5", "private", "private_ip"),
            ("172.16.3.4", "private", "private_ip"),
            ("192.168.0.1", "private", "private_ip"),
            ("127.0.0.1", "reserved", "reserved_ip"),
            ("169.254.169.254", "reserved", "reserved_ip"),
            ("224.0.0.1", "reserved", "reserved_ip"),
            ("240.0.0.1", "reserved", "reserved_ip"),
            ("::1", "reserved", "reserved_ip"),
        ],
    )
    @pytest.mark.parametrize("name", ["internetdb", "rdap", "ipapi"])
    def test_non_public_ip_is_skipped_without_any_request(self, http, name, ip, ip_class, reason):
        result = sources.run(name, ip)
        assert_common_fields(result, ok=False)
        assert result["skipped"] == reason
        assert result["ip_class"] == ip_class
        assert http.calls == []

    def test_one_source_crashing_does_not_raise(self, monkeypatch):
        def boom(_ip):
            raise RuntimeError("secret detail that must not leak")

        monkeypatch.setitem(sources.REGISTRY, "rdap", boom)
        result = sources.run("rdap", "8.8.8.8")
        assert_common_fields(result, ok=False)
        assert result["error"] == "내부 오류"


class TestTransportErrors:
    @pytest.mark.parametrize(
        "exception, message",
        [
            (requests.Timeout("GET https://x/?key=SECRET timed out"), "시간 초과"),
            (requests.ConnectionError("Max retries: /?key=SECRET"), "연결 실패"),
            (requests.TooManyRedirects("SECRET"), "요청 실패"),
        ],
    )
    @pytest.mark.parametrize("name, prefix", [("internetdb", INTERNETDB), ("rdap", RDAP), ("ipapi", IPAPI)])
    def test_errors_become_fixed_messages(self, http, name, prefix, exception, message):
        http.add(prefix, exception)
        result = sources.run(name, "8.8.8.8")
        assert_common_fields(result, ok=False)
        assert result["error"] == message
        assert "SECRET" not in str(result)

    @pytest.mark.parametrize("name, prefix", [("internetdb", INTERNETDB), ("rdap", RDAP), ("ipapi", IPAPI)])
    def test_non_json_and_wrong_shape(self, http, name, prefix):
        http.add(prefix, FakeResponse(200, FakeResponse.NOT_JSON))
        assert sources.run(name, "8.8.8.8")["error"] == "응답이 JSON이 아님"
        http.add(prefix, FakeResponse(200, ["not", "an", "object"]))
        assert sources.run(name, "8.8.8.8")["error"] == "응답 형식이 예상과 다름"

    @pytest.mark.parametrize("name, prefix", [("internetdb", INTERNETDB), ("rdap", RDAP), ("ipapi", IPAPI)])
    def test_server_error_status(self, http, name, prefix):
        http.add(prefix, FakeResponse(503))
        assert sources.run(name, "8.8.8.8")["error"] == "HTTP 503"

    def test_request_uses_timeout_and_user_agent(self, http):
        http.add(INTERNETDB, FakeResponse(404))
        sources.run("internetdb", "8.8.8.8")
        _, kwargs = http.calls[0]
        assert kwargs["timeout"] == config.API_TIMEOUT == 10
        assert kwargs["headers"]["User-Agent"] == config.HTTP_USER_AGENT


class TestInternetDB:
    def test_success(self, http):
        http.add(
            INTERNETDB,
            FakeResponse(
                200,
                {
                    "ip": "8.8.8.8",
                    "ports": [443, 53, 443],
                    "cpes": ["cpe:/a:nginx:nginx:1.18.0"],
                    "vulns": ["CVE-2021-23017"],
                    "hostnames": ["DNS.Google.", "dns.google"],
                    "tags": ["cdn"],
                },
            ),
        )
        result = sources.run("internetdb", "8.8.8.8")
        assert_common_fields(result, ok=True)
        assert http.urls == ["https://internetdb.shodan.io/8.8.8.8"]
        data = result["data"]
        assert data["found"] is True
        assert data["ports"] == [53, 443]
        assert data["cpes"] == ["cpe:/a:nginx:nginx:1.18.0"]
        assert data["vulns"] == ["CVE-2021-23017"]
        assert "추정" in data["vulns_note"]
        assert data["tags"] == ["cdn"]
        assert result["indicators"] == [{"type": "domain", "value": "dns.google"}]

    def test_404_means_no_data_not_error(self, http):
        http.add(INTERNETDB, FakeResponse(404, {"detail": "No information available"}))
        result = sources.run("internetdb", "8.8.8.8")
        assert_common_fields(result, ok=True)
        assert result["data"]["found"] is False
        assert result["data"]["ports"] == [] and result["data"]["vulns"] == []

    def test_unexpected_field_types_are_dropped(self, http):
        http.add(
            INTERNETDB,
            FakeResponse(200, {"ports": ["80", 70000, -1, True, 22], "cpes": "x", "vulns": [1, None, "CVE-1"], "hostnames": None}),
        )
        data = sources.run("internetdb", "8.8.8.8")["data"]
        assert data["ports"] == [22]
        assert data["cpes"] == [] and data["hostnames"] == [] and data["tags"] == []
        assert data["vulns"] == ["CVE-1"]

    def test_ipv6_url(self, http):
        http.add(INTERNETDB, FakeResponse(404))
        sources.run("internetdb", "2001:4860:4860:0:0:0:0:8888")
        assert http.urls == ["https://internetdb.shodan.io/2001:4860:4860::8888"]


class TestRdap:
    def test_arin_style_response(self, http):
        # rdap.org 는 302 로 RIR 에 넘긴다. 리다이렉트는 requests 에 맡기지 않고 직접, 허용된 호스트로만 따라간다.
        http.add(RDAP, FakeResponse(302, headers={"Location": "https://rdap.arin.net/registry/ip/8.8.8.8"}))
        http.add("https://rdap.arin.net/registry/ip/", FakeResponse(200, ARIN_BODY))
        result = sources.run("rdap", "8.8.8.8")
        assert_common_fields(result, ok=True)
        url, kwargs = http.calls[0]
        assert url == "https://rdap.org/ip/8.8.8.8"
        assert kwargs["allow_redirects"] is False and http.urls[1] == "https://rdap.arin.net/registry/ip/8.8.8.8"
        data = result["data"]
        assert data["found"] is True
        assert data["cidr"] == "8.8.8.0/24"
        assert data["registry"] == "ARIN"
        assert data["org"] == "Google LLC"
        assert data["name"] == "GOGL"
        assert data["handle"] == "NET-8-8-8-0-2"
        assert data["registered"] == "2023-12-28T17:24:33-05:00"
        assert data["changed"] == "2023-12-28T17:24:56-05:00"
        assert result["indicators"] == [{"type": "cidr", "value": "8.8.8.0/24"}]

    def test_range_without_cidr_extension(self, http):
        http.add(RDAP, FakeResponse(302, headers={"Location": "https://rdap.db.ripe.net/ip/193.0.0.1"}))
        http.add("https://rdap.db.ripe.net/ip/", FakeResponse(200, RIPE_BODY))
        data = sources.run("rdap", "193.0.0.1")["data"]
        assert data["cidr"] == "193.0.0.0/21"
        assert data["registry"] == "RIPE NCC"
        assert data["country"] == "NL"
        assert data["org"] == "RIPE NCC Operations"  # registrant 가 없으면 관리 담당
        assert data["registered"] is None

    def test_404_means_no_data(self, http):
        http.add(RDAP, FakeResponse(404))
        result = sources.run("rdap", "8.8.8.8")
        assert_common_fields(result, ok=True)
        assert result["data"] == {"found": False}

    def test_429_is_reported_as_rate_limit(self, http):
        http.add(RDAP, FakeResponse(429))
        result = sources.run("rdap", "8.8.8.8")
        assert_common_fields(result, ok=False)
        assert "429" in result["error"]

    def test_malformed_body_does_not_crash(self, http):
        http.add(
            RDAP,
            FakeResponse(
                200,
                {"cidr0_cidrs": "x", "entities": [1, {"vcardArray": "bad", "roles": "x"}], "events": [None, {}], "startAddress": 5},
            ),
        )
        result = sources.run("rdap", "8.8.8.8")
        assert_common_fields(result, ok=True)
        assert result["data"]["cidr"] is None and result["data"]["org"] is None
        assert result["indicators"] == []


class TestIpApi:
    def test_success(self, http):
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY, headers={"X-Rl": "44", "X-Ttl": "60"}))
        result = sources.run("ipapi", "8.8.8.8")
        assert_common_fields(result, ok=True)
        assert http.urls == [
            "http://ip-api.com/json/8.8.8.8"
            "?fields=status,message,country,city,isp,org,as,asname,reverse,hosting,proxy,mobile,query"
        ]
        data = result["data"]
        assert data["asn"] == "AS15169"
        assert data["as"] == "AS15169 Google LLC"
        assert data["isp"] == "Google LLC" and data["org"] == "Google Public DNS"
        assert data["country"] == "United States" and data["city"] == "Ashburn"
        assert data["hosting"] is True and data["proxy"] is False
        assert data["plaintext"] is True
        assert result["indicators"] == [
            {"type": "asn", "value": "AS15169"},
            {"type": "domain", "value": "dns.google"},
        ]

    def test_fail_status_is_an_error(self, http):
        http.add(IPAPI, FakeResponse(200, {"status": "fail", "message": "reserved range"}))
        result = sources.run("ipapi", "8.8.8.8")
        assert_common_fields(result, ok=False)
        assert result["error"] == "ip-api 실패: reserved range"

    def test_empty_as_and_reverse(self, http):
        http.add(IPAPI, FakeResponse(200, dict(IPAPI_BODY, **{"as": "", "reverse": ""})))
        result = sources.run("ipapi", "8.8.8.8")
        assert result["data"]["asn"] is None and result["data"]["reverse"] is None
        assert result["indicators"] == []

    def test_zero_remaining_blocks_further_calls_for_ttl(self, http):
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY, headers={"X-Rl": "0", "X-Ttl": "30"}))
        assert sources.run("ipapi", "8.8.8.8")["ok"] is True  # 이번 응답 자체는 유효
        blocked = sources.run("ipapi", "1.1.1.1")
        assert_common_fields(blocked, ok=False)
        assert "한도" in blocked["error"]
        assert len(http.calls) == 1  # 두 번째는 호출 자체를 하지 않았다

    def test_calls_resume_after_ttl(self, http, monkeypatch):
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY, headers={"X-Rl": "0", "X-Ttl": "30"}))
        sources.run("ipapi", "8.8.8.8")
        monkeypatch.setattr(ipapi, "_blocked_until", ipapi.time.monotonic() - 1)
        assert sources.run("ipapi", "8.8.8.8")["ok"] is True
        assert len(http.calls) == 2

    def test_429_blocks_too(self, http):
        http.add(IPAPI, FakeResponse(429, headers={"X-Ttl": "12"}))
        assert "429" in sources.run("ipapi", "8.8.8.8")["error"]
        assert "한도" in sources.run("ipapi", "8.8.8.8")["error"]
        assert len(http.calls) == 1

    def test_disabled_makes_no_request(self, http, monkeypatch):
        monkeypatch.setattr(config, "ENABLE_IPAPI", False)
        result = sources.run("ipapi", "8.8.8.8")
        assert_common_fields(result, ok=False)
        assert result["skipped"] == "disabled"
        assert http.calls == []


class TestIndicators:
    @pytest.mark.parametrize(
        "indicator_type, value, expected",
        [
            ("cert_sha256", "AB:CD:EF:01", "abcdef01"),
            ("cert_serial", "D9:B8:01:F2:DF:CA:79:84", "d9b801f2dfca7984"),
            ("ssh_hostkey", "84:26:a8:2b", "8426a82b"),
            ("file_hash", " ABCDEF ", "abcdef"),
            ("domain", "Example.COM.", "example.com"),
            ("cert_san", "*.Example.com", "*.example.com"),
            ("asn", "as15169", "AS15169"),
            ("asn", 15169, "AS15169"),
            ("cidr", "8.8.8.8/24", "8.8.8.0/24"),
            ("cert_subject", " CN=x, O=y ", "CN=x, O=y"),
        ],
    )
    def test_normalize(self, indicator_type, value, expected):
        assert indicators.normalize(indicator_type, value) == expected

    @pytest.mark.parametrize(
        "indicator_type, value",
        [
            ("cert_sha256", "not-hex!"),
            ("domain", "no spaces.com"),
            ("domain", "<script>.com"),
            ("domain", "localhost"),
            ("asn", "AS"),
            ("cidr", "example.com"),
            ("domain", ""),
            ("domain", None),
            ("asn", True),
        ],
    )
    def test_unusable_values_become_none(self, indicator_type, value):
        assert indicators.normalize(indicator_type, value) is None

    def test_unknown_type_is_a_bug(self):
        with pytest.raises(ValueError):
            indicators.normalize("ip", "8.8.8.8")

    def test_build_drops_bad_values_and_duplicates(self):
        built = indicators.build([("domain", "A.com"), ("domain", "a.com."), ("domain", None), ("asn", "AS1")])
        assert built == [{"type": "domain", "value": "a.com"}, {"type": "asn", "value": "AS1"}]

    def test_types_match_spec_13_3(self):
        assert indicators.TYPES == {
            "cert_sha256", "cert_serial", "ssh_hostkey", "cert_subject", "cert_issuer", "jarm", "ja4x",
            "http_hash", "favicon_hash", "domain", "cert_san", "cidr", "asn", "file_hash",
        }


def test_modules_expose_lookup():
    for module in (internetdb, rdap, ipapi):
        assert callable(module.lookup)
    assert base.PASSIVE == "passive"
