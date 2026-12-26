"""요청 한도 자동 재시도 (단일 IP 조회 · "새로 조회" · 일괄 조회 공용).

재시도 규칙은 static/retry.js 에 있고 화면(DOM)과 분리돼 있어, node 로 직접 돌려 본다
(tests/retry_scenarios.js). 화면 쪽 연결은 app.js 소스에서 확인한다.
서버 쪽 한도 규칙은 바뀌지 않았다 (test_batch.py, test_reputation.py).
"""
import json
import re
import shutil
import subprocess

import pytest

from conftest import ROOT

NODE = shutil.which("node")


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 재시도 규칙을 실행해 볼 수 없음")
    result = subprocess.run([NODE, str(ROOT / "tests" / "retry_scenarios.js")], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def script():
    return (ROOT / "static" / "app.js").read_text(encoding="utf-8")


def function_body(script, name):
    start = script.index(f"function {name}(")
    return script[start : script.index("\n}\n", start)]


class TestRetryRules:
    def test_limits_match_the_batch_constants(self, played):
        assert played["constants"] == {"retries": 6, "wait": 90, "pad": 300}

    def test_success_and_ordinary_errors_are_not_retried(self, played):
        for name in ("immediate", "plainError"):
            run = played[name]
            assert run["log"] == {"requests": 1, "sleeps": [], "waits": [], "resumes": 0}
            assert run["outcome"]["attempts"] == 1 and run["outcome"]["stopped"] == ""
        assert played["plainError"]["outcome"]["body"]["error"] == "HTTP 503"

    def test_waits_retry_after_then_retries_the_same_source(self, played):
        run = played["waitThenOk"]
        assert run["log"]["requests"] == 3 and run["log"]["resumes"] == 2
        assert run["log"]["sleeps"] == [12 * 1000 + 300, 4 * 1000 + 300]  # 초는 올림, 여유 0.3초
        assert run["log"]["waits"] == [
            {"attempt": 1, "seconds": 12, "future": True},
            {"attempt": 2, "seconds": 4, "future": True},
        ]
        assert run["outcome"]["body"]["ok"] is True and run["outcome"]["stopped"] == ""

    @pytest.mark.parametrize("name", ["tooLong", "justOverCap"])
    def test_long_wait_is_not_retried(self, played, name):
        run = played[name]
        assert run["log"]["requests"] == 1 and run["log"]["sleeps"] == [] and run["log"]["waits"] == []
        assert run["outcome"]["stopped"] == "too_long" and run["outcome"]["body"]["ok"] is False
        assert run["outcome"]["body"]["retry_after"] > 90  # 사유를 보여 줄 수 있게 응답은 그대로 남는다

    def test_wait_exactly_at_the_cap_is_retried(self, played):
        run = played["atCap"]
        assert run["log"]["sleeps"] == [90 * 1000 + 300] and run["outcome"]["body"]["ok"] is True

    def test_retry_count_is_capped(self, played):
        run = played["exhausted"]
        assert run["log"]["requests"] == 6 and len(run["log"]["sleeps"]) == 5
        assert run["outcome"]["stopped"] == "exhausted" and run["outcome"]["attempts"] == 6
        assert sum(run["log"]["sleeps"]) <= 5 * (90 * 1000 + 300)  # 전체 대기에도 상한이 있다

    def test_gives_up_when_a_later_answer_asks_for_a_long_wait(self, played):
        run = played["longAfterShort"]
        assert run["log"]["requests"] == 2 and run["outcome"]["stopped"] == "too_long"

    def test_new_lookup_cancels_the_wait_and_sends_nothing_more(self, played):
        run = played["cancelledWhileWaiting"]
        assert run["outcome"] is None
        assert run["log"]["requests"] == 1 and run["log"]["resumes"] == 0  # 대기 뒤의 재요청이 없다
        early = played["cancelledBeforeResponse"]
        assert early["outcome"] is None and early["log"]["sleeps"] == []

    def test_batch_stop_ends_without_waiting(self, played):
        run = played["stopped"]
        assert run["log"]["requests"] == 1 and run["log"]["sleeps"] == []
        assert run["outcome"]["body"]["ok"] is False

    def test_callbacks_are_optional(self, played):
        assert played["noCallbacks"]["outcome"]["body"]["ok"] is True

    def test_odd_bodies_are_never_retried(self, played):
        assert played["bodies"] == {
            "okWithRetryAfter": 0,
            "negative": 0,
            "text": 0,
            "numericText": 7,
            "missing": 0,
            "lastAttempt": 0,
        }

    def test_wait_is_shown_in_a_readable_unit(self, played):
        assert played["format"] == ["5초", "89초", "2분", "10분", "90분", "2시간", "24시간"]


class TestRetryModule:
    def test_has_no_dom_network_or_html_access(self):
        source = (ROOT / "static" / "retry.js").read_text(encoding="utf-8")
        for word in ("document", "fetch(", "innerHTML", "localStorage", "XMLHttpRequest", "eval("):
            assert word not in source

    def test_page_loads_it_before_app_js_as_a_static_file(self, call):
        html = call("GET", "/", token=None).get_data(as_text=True)
        first, second = '<script src="/static/retry.js"></script>', '<script src="/static/app.js"></script>'
        assert html.index(first) < html.index(second)
        assert len(re.findall(r"<script", html)) == 3 and "<script>" not in html
        response = call("GET", "/static/retry.js", token=None)
        assert response.status_code == 200
        assert "default-src 'self'" in response.headers["Content-Security-Policy"]


class TestFrontendWiring:
    def test_single_lookup_and_refresh_use_the_shared_retry(self, script):
        fetch = function_body(script, "fetchSource")
        assert "Retry.run(" in fetch and "sleep: waitSleep" in fetch and "seq === state.seq" in fetch
        assert "refresh ? { ip, refresh: true } : { ip }" in fetch  # 재시도도 같은 요청을 보낸다
        assert "fetchSource(seq, name, ip, false)" in function_body(script, "startLookup")
        refresh = function_body(script, "refreshCached")
        assert "fetchSource(seq, name, ip, true)" in refresh and "refresh: true" in refresh
        assert "/api/scan" not in fetch and "startScan" not in fetch  # 재시도가 능동 스캔을 건드리지 않는다

    def test_batch_uses_the_same_rules(self, script):
        batch = function_body(script, "batchFetch")
        assert "Retry.run(" in batch and "stopped: () => batch.stopped" in batch
        assert "BATCH_MAX" not in script  # 상수는 retry.js 한 곳에만 있다
        assert script.count("Retry.run(") == 2

    def test_starting_another_lookup_cancels_pending_waits(self, script):
        cancel = function_body(script, "cancelWaits")
        assert "clearTimeout(timer)" in cancel and "state.waiting = {}" in cancel
        for name in ("startLookup", "startBatch", "onSourceResult"):
            body = function_body(script, name)
            assert "cancelWaits()" in body
        start = function_body(script, "startLookup")
        assert start.index("state.seq += 1") < start.index("cancelWaits()") < start.index("fetchSource(")

    def test_lookup_button_is_usable_while_only_waiting(self, script):
        assert "!state.waiting[name]" in function_body(script, "refreshBusy")
        assert function_body(script, "fetchSource").count("refreshBusy()") == 2
        assert "refreshBusy()" in function_body(script, "settle")  # 다른 소스가 끝난 시점에도 다시 판단한다

    def test_waiting_source_shows_remaining_time_in_its_own_card(self, script):
        assert "요청 한도 대기 중 — ${left}초 후 자동 재시도" in function_body(script, "waitText")
        for name, marker in (
            ("renderPorts", 'loading("internetdb", 3)'),
            ("renderCve", 'loading("internetdb", 2)'),
            ("renderRdap", 'loading("rdap", 4)'),
            ("renderDnsbl", 'loading("dnsbl", 3)'),
            ("reputationRow", "waitNotice(name, false)"),
            ("reputationBadges", "waitNotice(name, true)"),
            ("renderSummary", "waitNotice(name, true)"),
        ):
            assert marker in function_body(script, name), name
        # 1초마다 글자만 바꾼다. 카드를 통째로 다시 그리지 않는다.
        tick = function_body(script, "tickWaits")
        assert "textContent" in tick and "renderAll" not in tick

    def test_giving_up_shows_unavailable_with_the_reason(self, script):
        text = function_body(script, "failureText")
        assert "조회 불가" in text and "대기가 길어 자동 재시도하지 않음" in text and "한도가 풀리지 않음" in text
        assert "retry_stopped: outcome.stopped" in function_body(script, "fetchSource")

    def test_no_inner_html(self, script):
        assert "innerHTML" not in script

    def test_readme_explains_automatic_retry(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "자동으로 다시 시도" in readme
