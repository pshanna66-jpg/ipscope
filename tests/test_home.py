"""첫 화면(사용 안내 + 소스 상태판), 남은 하루 한도 표시, 좁은 화면의 출처 뱃지, 서버가 끊긴 채 조회한 평판 카드.

화면 코드(static/app.js)는 node 에서 가짜 DOM·가짜 서버 응답으로 돌려 본다 (tests/home_scenarios.js).
서버 쪽은 /api/config 에 한도 전체 횟수(quota_limits)와 nmap 사용 가능 여부만 더했다.
"""
import json
import os
import re
import shutil
import subprocess

import pytest

import config
import ratelimit
import sources
from conftest import ROOT

NODE = shutil.which("node")
DOWN = "조회 불가 (서버에 연결할 수 없음)"
HOME = {"welcome": True, "results": False, "batch": False}


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run(
        [NODE, str(ROOT / "tests" / "home_scenarios.js")],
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


def rule(css, selector):
    """selector 로 시작하는 첫 규칙의 본문."""
    return re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css).group(1)


# ── 서버: /api/config ────────────────────────────────────────────────
class TestConfigApi:
    def test_capacity_is_the_smallest_long_window(self):
        limiter = ratelimit.RateLimiter({"a": ((4, 65), (480, 86400)), "b": ((950, 86400),), "c": (10, 10)})
        assert [limiter.capacity(name) for name in ("a", "b", "c", "missing")] == [480, 950, None, None]

    def test_quota_limits_match_the_quota_keys(self, call, monkeypatch, tmp_path):
        limiter = ratelimit.RateLimiter(config.RATE_LIMITS, state_file=str(tmp_path / "ratelimit.json"))
        monkeypatch.setattr(sources, "limiter", limiter)
        monkeypatch.setitem(config.API_KEYS, "virustotal", "k1")
        monkeypatch.setitem(config.API_KEYS, "abuseipdb", "k2")
        body = call("GET", "/api/config").get_json()
        assert body["quota_limits"] == {"virustotal": 480, "abuseipdb": 950}
        assert set(body["quota"]) == set(body["quota_limits"])
        assert all(0 <= body["quota"][name] <= total for name, total in body["quota_limits"].items())

    def test_sources_without_a_key_have_no_quota(self, call):
        body = call("GET", "/api/config").get_json()
        assert body["quota"] == {} and body["quota_limits"] == {}

    def test_reports_whether_nmap_is_available_without_its_path(self, call):
        response = call("GET", "/api/config")
        assert response.get_json()["nmap"] == {"available": False}  # 테스트용 스캔 관리자는 nmap 없이 만든다

    def test_nmap_flag_follows_the_scan_scopes(self, app, call):
        app.extensions["ipscope_scans"].scopes[config.NMAP_SCOPE] = range(1, 3)
        assert call("GET", "/api/config").get_json()["nmap"] == {"available": True}

    def test_key_values_never_leave_the_server(self, call, monkeypatch):
        for name in ("virustotal", "abuseipdb", "greynoise"):
            monkeypatch.setitem(config.API_KEYS, name, f"SECRET-{name}-VALUE")
        response = call("GET", "/api/config")
        assert "SECRET-" not in response.get_data(as_text=True)
        assert response.get_json()["keys"] == {"virustotal": True, "abuseipdb": True, "greynoise": True}

    def test_config_still_needs_the_session_token(self, call):
        assert call("GET", "/api/config", token="wrong").status_code == 403


# ── 첫 화면 ──────────────────────────────────────────────────────────
class TestWelcome:
    def test_shown_before_any_lookup(self, played):
        assert played["first"]["screen"] == HOME

    def test_page_carries_the_usage_guide(self, page):
        welcome = page[page.index('<section id="welcome"') : page.index('<section id="batch"')]
        assert "hidden" not in welcome.split(">")[0]  # 처음부터 보인다
        for needle in ("쉼표·공백·줄바꿈", "기본은 패시브", "능동 스캔은 체크해야 실행", "권한 있는 대상만 스캔", 'id="source-board"'):
            assert needle in welcome, needle

    def test_board_lists_every_source_then_cache_and_nmap(self, played):
        assert played["first"]["boardOrder"] == [
            "internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb", "greynoise", "cache", "nmap",
        ]

    def test_keyless_sources_are_on(self, played):
        for name in ("internetdb", "rdap", "ipapi", "dnsbl"):
            assert played["first"]["board"][name] == {"state": "on", "badge": "켜짐", "detail": "키 불필요"}

    def test_keyed_sources_show_registration_and_remaining_quota(self, played):
        board = played["first"]["board"]
        assert board["virustotal"] == {"state": "on", "badge": "켜짐", "detail": "키 등록됨 · 하루 한도 남은 횟수 480/480회"}
        assert board["abuseipdb"]["detail"] == "키 등록됨 · 하루 한도 남은 횟수 950/950회"

    def test_missing_keys_and_disabled_sources_say_so_in_words(self, played):
        bare = played["bare"]
        assert bare["virustotal"]["badge"] == bare["abuseipdb"]["badge"] == "키 없음"
        assert "외부 링크로 대체" in bare["virustotal"]["detail"] and "한도" not in bare["virustotal"]["detail"]
        assert bare["ipapi"] == {"state": "off", "badge": "꺼짐", "detail": "설정에서 꺼 둠"}
        assert played["bareBatchQuota"] == ""

    def test_greynoise_is_link_only_whatever_the_key(self, played):
        assert played["first"]["board"]["greynoise"]["badge"] == played["bare"]["greynoise"]["badge"] == "링크 전용"
        assert played["first"]["board"]["greynoise"]["detail"].startswith("키 없음 · ")
        assert played["bare"]["greynoise"]["detail"].startswith("키 등록됨 · ")

    def test_cache_row_shows_use_and_ttl(self, played):
        assert played["first"]["board"]["cache"]["badge"] == "사용 중"
        assert "6시간 동안" in played["first"]["board"]["cache"]["detail"]
        assert "1시간 30분 동안" in played["ttl90"]
        assert played["bare"]["cache"] == {"state": "off", "badge": "꺼짐", "detail": "매번 새로 조회합니다"}
        assert played["durations"] == ["10분", "1시간", "1시간 30분", "6시간", "2일"]

    def test_nmap_row(self, played):
        assert played["first"]["board"]["nmap"]["badge"] == "사용 불가"
        assert played["bare"]["nmap"] == {"state": "on", "badge": "사용 가능", "detail": "능동 스캔 범위에서 고를 수 있습니다"}

    def test_exhausted_quota_is_flagged(self, played):
        row = played["emptyBoard"]["virustotal"]
        assert row["state"] == "empty" and row["badge"] == "한도 소진" and row["detail"].endswith("0/480회")
        assert played["emptyBoard"]["abuseipdb"]["badge"] == "켜짐"

    def test_board_without_config_explains_itself(self, played):
        assert played["noConfig"] == {"message": {"state": "error", "badge": None, "detail": "서버 설정을 불러오지 못했습니다. 연결되면 다시 표시됩니다."}}

    def test_board_only_reads_key_flags(self, script):
        body = function_body(script, "boardSourceRow")
        assert "config.keys[entry.name] === true" in body  # 등록 여부(bool)만 본다


class TestNavigation:
    def test_lookup_hides_the_welcome_screen(self, played):
        assert played["lookup"]["screen"] == {"welcome": False, "results": True, "batch": False}
        assert played["batch"]["screen"] == {"welcome": False, "results": False, "batch": True}

    def test_title_returns_home_and_clears_the_lookup(self, played):
        home = played["home"]
        assert home["screen"] == HOME and home["button"] == "조회"
        assert json.loads(home["state"]) == {"result": None, "batch": None, "pending": 0}

    def test_home_refreshes_the_board_numbers(self, played):
        assert played["home"]["configCalls"] == 1
        assert played["home"]["board"]["virustotal"]["detail"].endswith("478/480회")
        assert played["home"]["board"]["abuseipdb"]["detail"].endswith("948/950회")

    def test_late_answers_after_going_home_are_dropped(self, played):
        during = played["homeDuring"]
        assert during["during"]["results"] is True
        assert during["after"] == HOME and during["result"] is True and during["busy"] is False

    def test_going_home_cancels_a_running_scan(self, played):
        assert played["homeScan"] == {"requests": ["DELETE /api/scan/job-1"], "screen": HOME}

    def test_going_home_from_a_batch(self, played):
        assert played["batchHome"] == {"screen": HOME, "batch": True}

    def test_rejected_input_brings_the_welcome_screen_back(self, played):
        assert played["invalid"] == {"screen": HOME, "error": "올바른 IP 주소가 아님"}

    def test_title_is_a_real_button(self, page, script):
        assert '<h1><button id="home-button" type="button" class="home-button"' in page
        assert '$("home-button").addEventListener("click", () => goHome());' in script


# ── 결과 화면의 남은 한도 ────────────────────────────────────────────
class TestQuotaOnResults:
    def test_reputation_card_shows_the_remaining_quota(self, played):
        reputation = played["lookup"]["reputation"]
        assert reputation["quota"] == "남은 하루 한도 — VirusTotal 479/480회 · AbuseIPDB 949/950회"
        assert reputation["text"].endswith(reputation["quota"])  # 카드 맨 아래 한 줄
        assert "최근 24시간" in reputation["quotaTitle"]

    def test_numbers_follow_every_lookup(self, played):
        assert played["second"] == "남은 하루 한도 — VirusTotal 478/480회 · AbuseIPDB 948/950회"

    def test_one_lookup_asks_for_fresh_numbers_without_a_request_per_source(self, played):
        assert 1 <= played["lookup"]["configCalls"] <= 2

    def test_cached_answers_do_not_trigger_a_recount(self, played):
        assert played["cached"] == {"quota": played["second"], "configCalls": 0}

    def test_batch_screen_shows_it_too(self, played):
        assert played["batch"]["quota"] == "남은 하루 한도 — VirusTotal 478/480회 · AbuseIPDB 948/950회"

    def test_exhausted_source_is_marked(self, played):
        assert played["emptyQuota"]["quotaEmpty"] == ["virustotal"]
        assert played["emptyQuota"]["quota"].startswith("남은 하루 한도 — VirusTotal 0/480회")

    def test_no_quota_line_without_numbers(self, played):
        assert played["down"]["reputation"]["quota"] is None or "회" in played["down"]["reputation"]["quota"]
        assert played["downNoKeys"]["quota"] is None


# ── 서버가 끊긴 채 조회 ──────────────────────────────────────────────
class TestReputationWhenServerIsDown:
    def test_card_ends_with_unavailable_and_reason(self, played):
        reputation = played["down"]["reputation"]
        assert reputation["loading"] == 0
        assert [(row["source"], row["state"]) for row in reputation["rows"]] == [("virustotal", "error"), ("abuseipdb", "error")]
        assert reputation["unavailable"] == [DOWN, DOWN]
        assert played["down"]["pending"] == 0 and played["down"]["ipClass"] is None

    def test_no_external_links_for_an_unverified_input(self, played):
        assert played["down"]["reputation"]["links"] == 0 and played["downNoKeys"]["links"] == 0

    def test_without_reputation_sources_there_is_one_line(self, played):
        assert played["downNoKeys"]["text"] == DOWN and played["downNoKeys"]["loading"] == 0

    def test_still_loading_while_answers_are_on_the_way(self, played):
        assert played["loading"] > 0
        assert played["loaded"]["loading"] == 0 and played["loaded"]["links"] == 3


# ── 스타일·안전 ──────────────────────────────────────────────────────
class TestStyleAndSafety:
    def test_origin_badge_may_wrap_inside_the_card(self, played, css):
        assert played["originBadge"].split() == ["badge", "badge-passive", "badge-origin"]
        origin = rule(css, ".badge-origin")
        assert "white-space: normal" in origin and "max-width: 100%" in origin and "overflow-wrap: anywhere" in origin
        assert css.index(".badge-origin {") > css.index(".badge {")  # 뒤에 와야 nowrap 을 이긴다
        meta = rule(css, ".card-meta")
        assert "min-width: 0" in meta and "max-width: 100%" in meta

    def test_welcome_stacks_on_narrow_screens(self, css):
        narrow = css[css.rindex("@media (max-width: 820px)") :]
        assert ".welcome" in narrow and "grid-template-columns: minmax(0, 1fr)" in narrow
        assert "@media (max-width: 520px)" in css and "grid-column: 1 / -1" in css

    def test_board_colours_come_from_theme_variables(self, css):
        block = css[css.index("/* ── 첫 화면") :]
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b", block)  # 다크모드에서 바뀌는 변수만 쓴다

    def test_state_is_written_in_words(self, played):
        for row in played["first"]["board"].values():
            assert row["badge"]

    def test_no_html_injection_paths_or_inline_code(self, script, page):
        assert "innerHTML" not in script and "insertAdjacentHTML" not in script and "document.write" not in script
        assert page.count("<script") == 3 and "<style" not in page and " style=" not in page
        assert not re.search(r"\son[a-z]+=", page)

    def test_readme_describes_the_first_screen(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("첫 화면", "API 키", "남은 횟수"):
            assert needle in readme, needle
