"""POST /api/source/<name>, GET /api/config, 입력 검증, IP 분류별 동작, 로컬 로그 테스트."""
import pytest
import requests

import config
import sources
from conftest import TEST_TOKEN, FakeResponse
from test_sources import ARIN_BODY, INTERNETDB, IPAPI, IPAPI_BODY, RDAP


@pytest.fixture()
def lookup(call):
    def _lookup(name, ip, **kwargs):
        return call("POST", f"/api/source/{name}", json={"ip": ip}, **kwargs)

    return _lookup


class TestApiConfig:
    def test_lists_enabled_sources_and_key_flags(self, call):
        body = call("GET", "/api/config").get_json()
        assert body["ok"] is True
        assert body["sources"] == ["internetdb", "rdap", "ipapi", "dnsbl"]
        assert set(body["keys"]) == {"virustotal", "abuseipdb", "greynoise"}
        assert all(type(value) is bool for value in body["keys"].values())
        assert body["scan_scopes"] == [
            {"name": "common", "label": "Common", "ports": 30},
            {"name": "top100", "label": "Top 100", "ports": 100},
        ]

    def test_key_values_are_never_returned(self, call, monkeypatch):
        monkeypatch.setitem(config.API_KEYS, "virustotal", "SUPER-SECRET-KEY-VALUE")
        response = call("GET", "/api/config")
        assert response.get_json()["keys"] == {"virustotal": True, "abuseipdb": False, "greynoise": False}
        assert "SUPER-SECRET-KEY-VALUE" not in response.get_data(as_text=True)

    def test_disabled_ipapi_is_not_listed(self, call, monkeypatch):
        monkeypatch.setattr(config, "ENABLE_IPAPI", False)
        assert call("GET", "/api/config").get_json()["sources"] == ["internetdb", "rdap", "dnsbl"]


class TestApiSourceRequestChecks:
    def test_security_checks_still_apply(self, lookup, call, http):
        assert lookup("internetdb", "8.8.8.8", token=None).status_code == 403
        assert lookup("internetdb", "8.8.8.8", origin="https://evil.example").status_code == 403
        assert lookup("internetdb", "8.8.8.8", host="http://evil.example").status_code == 403
        response = call("POST", "/api/source/internetdb", data="ip=8.8.8.8", content_type="text/plain")
        assert response.status_code == 415
        assert call("GET", "/api/source/internetdb").status_code == 405
        assert http.calls == []

    @pytest.mark.parametrize("name", ["nope", "portscan", "greynoise", "__init__", "base", "..%2fapp"])
    def test_unregistered_source_is_404(self, lookup, http, name):
        response = lookup(name, "8.8.8.8")
        assert response.status_code == 404
        assert response.get_json()["ok"] is False
        assert http.calls == []

    @pytest.mark.parametrize("body", ["[]", '"8.8.8.8"', "5", "null", "{}", '{"address": "8.8.8.8"}'])
    def test_body_without_ip_is_400(self, call, http, body):
        response = call("POST", "/api/source/internetdb", data=body, content_type="application/json")
        assert response.status_code == 400
        assert http.calls == []

    def test_broken_json_is_400(self, call):
        response = call("POST", "/api/source/internetdb", data="{not json", content_type="application/json")
        assert response.status_code == 400

    @pytest.mark.parametrize(
        "value",
        [
            "example.com",
            "http://8.8.8.8",
            "https://example.com/8.8.8.8",
            "8.8.8.8:80",
            "8.8.8.0/24",
            "8.8.8.8/../x",
            "8.8.8",
            "8.8.8.8, 1.1.1.1",
            "",
            "   ",
            None,
            134744072,
            ["8.8.8.8"],
            {"ip": "8.8.8.8"},
        ],
    )
    @pytest.mark.parametrize("name", ["internetdb", "rdap", "ipapi"])
    def test_invalid_ip_gets_clear_400(self, lookup, http, name, value):
        response = lookup(name, value)
        assert response.status_code == 400
        body = response.get_json()
        assert body["ok"] is False
        assert "올바른 IP 주소가 아님" in body["error"]
        assert http.calls == []

    def test_surrounding_whitespace_is_trimmed(self, lookup, http):
        http.add(INTERNETDB, FakeResponse(404))
        response = lookup("internetdb", "  8.8.8.8\n")
        assert response.status_code == 200
        assert response.get_json()["ip"] == "8.8.8.8"
        assert http.urls == ["https://internetdb.shodan.io/8.8.8.8"]


class TestApiSourceBehaviour:
    def test_public_ip_runs_each_source(self, lookup, http):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53, 443], "hostnames": ["dns.google"]}))
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY))
        for name in ("internetdb", "rdap", "ipapi"):
            response = lookup(name, "8.8.8.8")
            assert response.status_code == 200
            body = response.get_json()
            assert body["ok"] is True
            assert body["source"] == name
            assert body["ip"] == "8.8.8.8" and body["ip_class"] == "public"
            assert body["origin"] == "passive" and body["cached"] is False
            assert isinstance(body["indicators"], list) and body["indicators"]
            assert isinstance(body["data"], dict)
        assert len(http.calls) == 3  # 소스 하나당 외부 요청 한 번

    @pytest.mark.parametrize(
        "ip, ip_class, reason",
        [
            ("192.168.1.10", "private", "private_ip"),
            ("10.20.30.40", "private", "private_ip"),
            ("127.0.0.1", "reserved", "reserved_ip"),
            ("169.254.1.1", "reserved", "reserved_ip"),
            ("239.1.1.1", "reserved", "reserved_ip"),
            ("0.0.0.0", "reserved", "reserved_ip"),
        ],
    )
    def test_private_and_reserved_are_skipped(self, lookup, http, ip, ip_class, reason):
        for name in ("internetdb", "rdap", "ipapi"):
            body = lookup(name, ip).get_json()
            assert body["ok"] is False
            assert body["skipped"] == reason
            assert body["ip_class"] == ip_class
            assert body["origin"] == "passive" and body["cached"] is False and body["indicators"] == []
        assert http.calls == []  # 내부 IP가 외부로 나가지 않았다

    def test_one_failing_source_does_not_affect_others(self, lookup, http):
        http.add(INTERNETDB, requests.Timeout("boom"))
        http.add(RDAP, FakeResponse(200, ARIN_BODY))
        http.add(IPAPI, FakeResponse(200, IPAPI_BODY))
        failed = lookup("internetdb", "8.8.8.8")
        assert failed.status_code == 200
        assert failed.get_json()["ok"] is False and failed.get_json()["error"] == "시간 초과"
        assert lookup("rdap", "8.8.8.8").get_json()["ok"] is True
        assert lookup("ipapi", "8.8.8.8").get_json()["ok"] is True

    def test_internal_crash_is_contained(self, lookup, monkeypatch):
        def boom(_ip):
            raise RuntimeError("/Users/someone/secret/path")

        monkeypatch.setitem(sources.REGISTRY, "rdap", boom)
        response = lookup("rdap", "8.8.8.8")
        assert response.status_code == 200
        assert response.get_json()["error"] == "내부 오류"
        assert "secret" not in response.get_data(as_text=True)

    def test_disabled_ipapi_is_skipped(self, lookup, http, monkeypatch):
        monkeypatch.setattr(config, "ENABLE_IPAPI", False)
        body = lookup("ipapi", "8.8.8.8").get_json()
        assert body["skipped"] == "disabled"
        assert http.calls == []

    def test_ipv6_is_accepted(self, lookup, http):
        http.add(INTERNETDB, FakeResponse(404))
        body = lookup("internetdb", "2001:4860:4860::8888").get_json()
        assert body["ok"] is True and body["ip_class"] == "public"


class TestAuditLog:
    def read(self, log_file):
        return log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []

    def test_lookups_are_logged(self, lookup, http, log_file):
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        http.add(RDAP, requests.Timeout("x"))
        lookup("internetdb", "8.8.8.8")
        lookup("rdap", "8.8.8.8")
        lookup("ipapi", "192.168.0.1")
        lines = self.read(log_file)
        assert len(lines) == 3
        assert "lookup ip=8.8.8.8 class=public source=internetdb origin=passive result=ok active_scan=no" in lines[0]
        assert "source=rdap origin=passive result=error active_scan=no" in lines[1]
        assert "ip=192.168.0.1 class=private source=ipapi origin=passive result=skipped:private_ip" in lines[2]
        assert all(line[:4].isdigit() and "T" in line.split(" ")[0] for line in lines)  # 시각

    def test_rejected_input_is_not_written(self, lookup, call, log_file):
        lookup("internetdb", "evil.example\nlookup ip=1.1.1.1 forged")
        lookup("nope", "8.8.8.8")
        call("POST", "/api/source/internetdb", json={"ip": "8.8.8.8"}, token=None)
        assert self.read(log_file) == []

    def test_log_never_contains_token_or_keys(self, lookup, http, log_file, monkeypatch):
        monkeypatch.setitem(config.API_KEYS, "virustotal", "SUPER-SECRET-KEY-VALUE")
        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        lookup("internetdb", "8.8.8.8")
        text = log_file.read_text(encoding="utf-8")
        assert TEST_TOKEN not in text and "SUPER-SECRET-KEY-VALUE" not in text

    def test_log_file_is_gitignored(self):
        from conftest import ROOT

        assert "*.log" in (ROOT / ".gitignore").read_text(encoding="utf-8").split()
        assert config.LOG_FILE.endswith("ipscope.log")


class TestUiSupport:
    """3단계 UI가 기대는 서버 쪽 약속."""

    def test_config_serves_reputation_deeplinks(self, call):
        links = call("GET", "/api/config").get_json()["deeplinks"]
        assert [link["name"] for link in links] == ["virustotal", "abuseipdb", "greynoise"]
        for link in links:
            assert link["url"].startswith("https://") and link["url"].count("{ip}") == 1
            assert link["label"]

    def test_page_has_passive_ui_skeleton(self, call):
        html = call("GET", "/", token=None).get_data(as_text=True)
        for needle in (
            'id="lookup-form"', 'id="ip-input"', 'id="mode-badge"', "패시브 전용", "실시간 · 내 스캔",
            "캐시 · 제3자", 'id="card-summary"', 'id="card-ports"', 'id="card-cve"',
            "버전 기반 추정 — 실제 취약 여부 미확인", 'id="card-reputation"', 'id="card-rdap"',
            'id="export-json"', 'id="export-csv"',
        ):
            assert needle in html, needle

    def test_active_scan_is_opt_in_and_off_by_default(self, call):
        html = call("GET", "/", token=None).get_data(as_text=True)
        assert '<input id="active-toggle" type="checkbox" autocomplete="off">' in html  # checked 없음
        assert "checked" not in html
        for needle in (
            "능동 스캔 포함", 'id="scan-scope"', 'id="scan-modal" class="modal" hidden', 'role="dialog"',
            "이 PC의 IP가 대상 서버 로그에 남습니다. 권한이 있는 대상이거나 분석 전용 환경에서만 진행하세요.",
            'id="modal-cancel"', "스캔 실행", "내부망 대상", 'id="scan-progress"', 'id="scan-cancel"',
            'id="card-pivot"',
        ):
            assert needle in html, needle

    def test_frontend_uses_in_page_modal_and_resets_toggle(self):
        from conftest import ROOT

        source = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        for banned in ("confirm(", "alert(", "prompt("):
            assert banned not in source.replace("modal-confirm", "")
        assert '$("active-toggle").checked = false' in source and '"pageshow"' in source
        assert "confirm: true" in source and "/api/classify" in source

    def test_pivot_link_templates_come_from_config(self, call):
        links = call("GET", "/api/config").get_json()["pivot_links"]
        assert set(links) == {"cert_sha256", "cert_sha1", "cert_serial", "cert_subject_cn", "cert_issuer_cn", "ssh_md5"}
        for templates in links.values():
            for link in templates:
                assert link["url"].startswith("https://") and link["label"]
                assert "{value}" in link["url"] or "{decimal}" in link["url"]
        assert any(link["url"] == "https://crt.sh/?q={value}" for link in links["cert_sha256"])
        assert any("ssl.cert.fingerprint%3A{value}" in link["url"] for link in links["cert_sha1"])
        assert any("ssl.cert.serial%3A{decimal}" in link["url"] for link in links["cert_serial"])


class TestClassify:
    @pytest.mark.parametrize(
        "ip, ip_class",
        [("8.8.8.8", "public"), ("192.168.0.1", "private"), ("127.0.0.1", "reserved"), (" 10.0.0.1 ", "private")],
    )
    def test_classifies_without_any_external_request(self, call, http, ip, ip_class):
        response = call("POST", "/api/classify", json={"ip": ip})
        assert response.status_code == 200
        assert response.get_json() == {"ok": True, "ip": ip.strip(), "ip_class": ip_class}
        assert http.calls == []

    @pytest.mark.parametrize("body", ['{"ip": "example.com"}', '{"ip": "8.8.8.8:80"}', "{}", "[]", "null", '{"ip": 5}'])
    def test_invalid_input_is_400(self, call, body):
        response = call("POST", "/api/classify", data=body, content_type="application/json")
        assert response.status_code == 400
        assert "올바른 IP 주소가 아님" in response.get_json()["error"]

    def test_requires_token(self, call):
        assert call("POST", "/api/classify", json={"ip": "8.8.8.8"}, token=None).status_code == 403

    def test_external_links_are_opened_safely(self):
        from conftest import ROOT

        source = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        assert 'target: "_blank", rel: "noopener noreferrer"' in source
        assert 'link.url.replace("{ip}", encodeURIComponent(ip))' in source

    def test_readme_carries_operational_warnings(self):
        from conftest import ROOT

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("인가된 대상", "분석 전용 환경", "평문(HTTP)", "비상업"):
            assert needle in readme, needle
