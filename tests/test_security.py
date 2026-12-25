"""스펙 6장 로컬 앱 보안 8개 항목 테스트. 클래스 하나가 항목 하나에 대응한다."""
import re
from html.parser import HTMLParser

import pytest

import config
import security
from app import create_app
from conftest import BASE_URL, ROOT, TEST_PORT, TEST_TOKEN


class TestItem1Binding:
    """1. 127.0.0.1 바인딩, debug 금지. (실제 소켓 확인은 test_live_server.py)"""

    def test_host_is_loopback_only(self):
        assert config.HOST == "127.0.0.1"

    def test_host_cannot_be_changed_by_environment(self, monkeypatch):
        import importlib

        monkeypatch.setenv("IPSCOPE_HOST", "0.0.0.0")
        monkeypatch.setenv("HOST", "0.0.0.0")
        try:
            assert importlib.reload(config).HOST == "127.0.0.1"
        finally:
            monkeypatch.undo()
            importlib.reload(config)

    def test_debug_is_off(self, app):
        assert config.DEBUG is False
        assert app.debug is False

    def test_run_call_uses_config_constants(self):
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        assert "host=config.HOST" in source
        assert "debug=config.DEBUG" in source
        assert "0.0.0.0" not in source


class TestItem2HostHeader:
    """2. Host 헤더 검증 (DNS rebinding 차단)."""

    @pytest.mark.parametrize("host", [BASE_URL, f"http://localhost:{TEST_PORT}"])
    def test_allowed_hosts_pass(self, call, host):
        assert call("GET", "/", host=host).status_code == 200
        assert call("GET", "/api/config", host=host).status_code == 200

    @pytest.mark.parametrize(
        "host",
        [
            f"http://evil.example:{TEST_PORT}",
            "http://evil.example",
            "http://127.0.0.1",  # 포트 없음
            "http://127.0.0.1:9999",  # 다른 포트
            f"http://127.0.0.1.evil.example:{TEST_PORT}",
            f"http://192.168.0.10:{TEST_PORT}",
        ],
    )
    @pytest.mark.parametrize("path", ["/", "/api/config", "/static/app.js"])
    def test_other_hosts_get_403(self, call, host, path):
        response = call("GET", path, host=host)
        assert response.status_code == 403
        assert response.get_json()["ok"] is False

    def test_missing_host_is_rejected(self):
        assert security.check_host(None, TEST_PORT) == (403, "허용되지 않은 Host 헤더")
        assert security.check_host("", TEST_PORT) is not None

    def test_host_comparison_ignores_case(self):
        assert security.check_host(f"LOCALHOST:{TEST_PORT}", TEST_PORT) is None


class TestItem3PostJson:
    """3. 본문이 있는 요청은 Content-Type: application/json 아니면 415."""

    def test_json_post_passes(self, call):
        assert call("POST", "/api/echo", json={"ip": "1.2.3.4"}).status_code == 200

    @pytest.mark.parametrize(
        "content_type",
        ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data", None],
    )
    def test_non_json_post_gets_415(self, call, content_type):
        response = call("POST", "/api/echo", data='{"ip": "1.2.3.4"}', content_type=content_type)
        assert response.status_code == 415

    def test_415_applies_even_to_unknown_api_paths(self, call):
        response = call("POST", "/api/source/whatever", data="ip=1.2.3.4", content_type="text/plain")
        assert response.status_code == 415

    def test_json_with_charset_passes(self, call):
        response = call(
            "POST", "/api/echo", data="{}", content_type="application/json; charset=utf-8"
        )
        assert response.status_code == 200

    def test_delete_without_body_passes_with_token(self, call):
        assert call("DELETE", "/api/echo").status_code == 200


class TestItem4SessionToken:
    """4. 세션 토큰: 기동 시 생성, 페이지에 삽입, /api/* 에서 검증."""

    def test_correct_token_passes(self, call):
        assert call("GET", "/api/config").status_code == 200

    @pytest.mark.parametrize("token", [None, "", "wrong", TEST_TOKEN + "x", TEST_TOKEN[:-1]])
    def test_missing_or_wrong_token_gets_403(self, call, token):
        assert call("GET", "/api/config", token=token).status_code == 403
        assert call("POST", "/api/echo", token=token, json={}).status_code == 403
        assert call("DELETE", "/api/echo", token=token).status_code == 403

    def test_non_ascii_token_is_rejected_not_crashed(self):
        assert security.check_token("토큰", TEST_TOKEN) == (403, "세션 토큰이 없거나 일치하지 않음")

    def test_token_in_query_string_is_not_accepted(self, call):
        response = call("GET", f"/api/config?token={TEST_TOKEN}", token=None)
        assert response.status_code == 403

    def test_unknown_api_path_without_token_is_403_not_404(self, call):
        assert call("GET", "/api/nope", token=None).status_code == 403
        assert call("GET", "/api/nope").status_code == 404

    def test_index_embeds_token(self, call):
        response = call("GET", "/", token=None)
        assert response.status_code == 200
        assert f'<meta name="ipscope-token" content="{TEST_TOKEN}">' in response.get_data(as_text=True)
        assert response.headers["Cache-Control"] == "no-store"

    def test_token_is_random_per_start(self):
        first = create_app(port=TEST_PORT).config["IPSCOPE_TOKEN"]
        second = create_app(port=TEST_PORT).config["IPSCOPE_TOKEN"]
        assert first != second
        assert len(first) >= 43  # token_urlsafe(32)

    def test_token_comparison_uses_compare_digest(self):
        source = (ROOT / "security.py").read_text(encoding="utf-8")
        assert "hmac.compare_digest" in source

    def test_token_never_appears_in_api_responses(self, call):
        assert TEST_TOKEN not in call("GET", "/api/config").get_data(as_text=True)
        assert TEST_TOKEN not in call("GET", "/api/config", token="wrong").get_data(as_text=True)


class TestItem5Origin:
    """5. Origin 헤더가 있으면 자기 자신과 일치해야 함."""

    def test_no_origin_passes(self, call):
        assert call("GET", "/api/config").status_code == 200

    @pytest.mark.parametrize("origin", [BASE_URL, f"http://localhost:{TEST_PORT}"])
    def test_own_origin_passes(self, call, origin):
        assert call("POST", "/api/echo", origin=origin, json={}).status_code == 200

    @pytest.mark.parametrize(
        "origin",
        [
            "https://evil.example",
            "null",
            "",
            "http://127.0.0.1",
            "http://127.0.0.1:9999",
            f"https://127.0.0.1:{TEST_PORT}",
            f"http://127.0.0.1:{TEST_PORT}.evil.example",
        ],
    )
    def test_foreign_origin_gets_403_even_with_valid_token(self, call, origin):
        assert call("GET", "/api/config", origin=origin).status_code == 403
        assert call("POST", "/api/echo", origin=origin, json={}).status_code == 403
        assert call("GET", "/", origin=origin).status_code == 403


class TestItem6NoCors:
    """6. CORS 헤더를 추가하지 않는다."""

    @staticmethod
    def cors_headers(response):
        return [name for name, _ in response.headers if name.lower().startswith("access-control-")]

    def test_no_cors_headers_on_normal_responses(self, call):
        for response in (
            call("GET", "/"),
            call("GET", "/api/config"),
            call("POST", "/api/echo", json={}),
            call("GET", "/api/config", origin="https://evil.example"),
        ):
            assert self.cors_headers(response) == []

    def test_preflight_is_not_approved(self, call):
        response = call(
            "OPTIONS",
            "/api/echo",
            token=None,
            origin="https://evil.example",
            headers={
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type, x-ipscope-token",
            },
        )
        assert response.status_code == 403
        assert self.cors_headers(response) == []

    def test_flask_cors_is_not_used(self):
        for name in ("requirements.txt", "requirements-dev.txt"):
            assert "cors" not in (ROOT / name).read_text(encoding="utf-8").lower()
        for path in ROOT.glob("*.py"):
            assert "flask_cors" not in path.read_text(encoding="utf-8")


class _InlineFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.problems = []
        self._inline_tag = None

    def handle_starttag(self, tag, attrs):
        names = {name for name, _ in attrs}
        if tag == "script" and "src" not in names:
            self._inline_tag = tag
        if tag == "style":
            self.problems.append("<style> 블록")
        if "style" in names:
            self.problems.append(f"<{tag}> 의 style 속성")
        for name, value in attrs:
            if name.startswith("on"):
                self.problems.append(f"<{tag}> 의 {name} 핸들러")
            if name in ("src", "href") and value and re.match(r"(?i)\s*(https?:)?//|\s*javascript:", value):
                self.problems.append(f"<{tag}> 의 외부/스크립트 URL {value}")

    def handle_data(self, data):
        if self._inline_tag and data.strip():
            self.problems.append("인라인 <script>")

    def handle_endtag(self, tag):
        self._inline_tag = None


class TestItem7OutputEscaping:
    """7. CSP 적용, 인라인 스크립트 없음, 외부 값은 textContent로만."""

    def test_csp_on_every_kind_of_response(self, call):
        responses = [
            call("GET", "/"),
            call("GET", "/static/app.js"),
            call("GET", "/static/style.css"),
            call("GET", "/api/config"),
            call("GET", "/api/config", token=None),  # 403
            call("GET", "/nope"),  # 404
            call("POST", "/api/echo", data="x", content_type="text/plain"),  # 415
        ]
        for response in responses:
            csp = response.headers.get("Content-Security-Policy", "")
            assert "default-src 'self'" in csp
            assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
            assert response.headers.get("X-Content-Type-Options") == "nosniff"

    def test_rendered_page_has_nothing_inline(self, call):
        finder = _InlineFinder()
        finder.feed(call("GET", "/").get_data(as_text=True))
        assert finder.problems == []

    def test_page_loads_only_static_files(self, call):
        html = call("GET", "/").get_data(as_text=True)
        assert '<script src="/static/app.js"></script>' in html
        assert '<link rel="stylesheet" href="/static/style.css">' in html
        assert call("GET", "/static/app.js").status_code == 200
        assert call("GET", "/static/style.css").status_code == 200

    def test_template_values_are_html_escaped(self):
        hostile = '"><script>alert(1)</script>'
        client = create_app(port=TEST_PORT, token=hostile).test_client()
        html = client.get("/", base_url=BASE_URL).get_data(as_text=True)
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html

    def test_frontend_never_uses_html_injection_apis(self):
        banned = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")
        for path in (ROOT / "static").glob("*.js"):
            source = path.read_text(encoding="utf-8")
            for name in banned:
                assert name not in source, f"{path.name} 에 {name} 사용"

    def test_error_responses_are_json_not_html(self, call):
        response = call("GET", "/<script>alert(1)</script>")
        assert response.status_code == 404
        assert response.mimetype == "application/json"


class TestItem8Ssrf:
    """8. 사용자 입력은 ipaddress 검증을 통과한 IP 문자열로만 쓴다."""

    @pytest.mark.parametrize(
        "value, expected",
        [
            ("8.8.8.8", "8.8.8.8"),
            ("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"),
            ("2001:DB8::1", "2001:db8::1"),
        ],
    )
    def test_valid_ip_is_normalized(self, value, expected):
        assert security.parse_ip(value) == expected

    @pytest.mark.parametrize(
        "value",
        [
            "example.com",
            "localhost",
            "http://1.2.3.4",
            "1.2.3.4:80",
            "1.2.3.4/24",
            "1.2.3.4/../admin",
            "1.2.3.4?x=1",
            "1.2.3.4#frag",
            "1.2.3.4@evil.example",
            "evil.example#1.2.3.4",
            " 1.2.3.4",
            "1.2.3.4 ",
            "1.2.3.4\n",
            "1.2.3.4\r\nHost: evil.example",
            "1.2.3",
            "127.1",
            "0x7f.0.0.1",
            "01.02.03.04",
            "2130706433",
            "１.２.３.４",
            "[::1]",
            "fe80::1%en0",
            "",
            None,
            2130706433,
            b"1.2.3.4",
            ["1.2.3.4"],
        ],
    )
    def test_anything_else_is_rejected(self, value):
        with pytest.raises(ValueError):
            security.parse_ip(value)

    def test_validated_value_is_safe_inside_a_url(self):
        for value in ("8.8.8.8", "2001:db8::1"):
            assert re.fullmatch(r"[0-9a-f.:]+", security.parse_ip(value))

    @pytest.mark.parametrize(
        "value, expected",
        [
            ("8.8.8.8", "public"),
            ("172.32.0.1", "public"),
            ("2001:4860:4860::8888", "public"),
            ("10.1.2.3", "private"),
            ("172.16.0.1", "private"),
            ("172.31.255.254", "private"),
            ("192.168.1.1", "private"),
            ("fd00::1", "private"),
            ("::ffff:10.0.0.1", "private"),
            ("127.0.0.1", "reserved"),
            ("169.254.169.254", "reserved"),
            ("224.0.0.1", "reserved"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "reserved"),
            ("0.0.0.0", "reserved"),
            ("100.64.0.1", "reserved"),
            ("192.0.2.1", "reserved"),
            ("::1", "reserved"),
            ("fe80::1", "reserved"),
            ("ff02::1", "reserved"),
            ("::ffff:127.0.0.1", "reserved"),
        ],
    )
    def test_ip_classification(self, value, expected):
        assert security.classify_ip(value) == expected

    def test_classify_rejects_non_ip(self):
        with pytest.raises(ValueError):
            security.classify_ip("example.com")
