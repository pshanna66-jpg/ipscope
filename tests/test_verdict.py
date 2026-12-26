"""종합 판정(위험 / 주의 / 특이 신호 없음 / 판단 불가)과 상단 바 정리.

화면 코드(static/app.js)를 node 에서 가짜 DOM·가짜 서버 응답으로 그대로 돌려 본다
(tests/verdict_scenarios.js). 판정은 서버(verdict.py)가 계산하고 화면은 보여 주기만 한다. 가짜 서버도 진짜 verdict.py 를 불러 판정을 낸다
(tests/fake_verdict.js). 규칙 자체의 시험은 tests/test_verdict_server.py 에 있다.
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from conftest import ROOT

NODE = shutil.which("node")
QUIET = ["VT 0/92", "AbuseIPDB 0%", "블랙리스트 등재 없음"]
ALL_FAILED = ["VirusTotal(조회 불가)", "AbuseIPDB(조회 불가)", "블랙리스트(조회 불가)"]
NO_KEYS = ["VirusTotal(키 없음)", "AbuseIPDB(키 없음)"]
DOWN = "서버에 연결할 수 없습니다. IPScope 앱(python app.py)이 켜져 있는지 확인하세요. 다시 연결되면 이 경고는 사라집니다."


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run(
        [NODE, str(ROOT / "tests" / "verdict_scenarios.js")],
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
def call_page():
    return (ROOT / "templates" / "index.html").read_text(encoding="utf-8")


def function_body(script, name):
    start = script.index(f"function {name}(")
    return script[start : script.index("\n}\n", start)]


def verdict(played, key):
    rule = played["rules"][key]
    return rule["level"], rule["label"], rule["evidence"], rule["missing"]


class TestLevels:
    def test_there_are_four_levels_plus_pending(self, played):
        levels = played["constants"]["levels"]
        assert {key: value["label"] for key, value in levels.items()} == {
            "danger": "위험", "warn": "주의", "none": "특이 신호 없음", "unknown": "판단 불가", "pending": "조회 중",
        }
        ranks = [levels[key]["rank"] for key in ("danger", "warn", "none", "unknown")]
        assert ranks == sorted(ranks, reverse=True) and levels["pending"]["rank"] is None

    def test_no_level_claims_the_host_is_fine(self, played, script):
        for value in played["constants"]["levels"].values():
            assert "정상" not in value["label"] and "안전" not in value["label"]
        # 판정을 만드는 코드 어디에도 그런 낱말이 단계 이름으로 나오지 않는다 ("안전을 보증하지 않습니다"는 경고 문구다).
        for name in ("computeVerdict", "verdictBadge", "batchVerdictCell"):
            body = function_body(script, name)
            assert "정상" not in body and "안전" not in body

    def test_note_says_it_is_only_a_reference(self, played):
        note = played["constants"]["note"]
        assert "참고용" in note and "안전을 보증하지 않습니다" in note


class TestRules:
    def test_danger_at_the_virustotal_malicious_threshold(self, played):
        assert played["constants"]["thresholds"]["vt_malicious_danger"] == 5
        assert verdict(played, "5.5.5.5") == ("danger", "위험", ["VT 5/92", "AbuseIPDB 0%", "블랙리스트 등재 없음"], [])

    def test_suspicious_engines_do_not_count_toward_danger(self, played):
        # 악성 4 + 의심 3: 탐지는 7건이지만 악성만으로는 임계값(5) 미만이다.
        level, _, evidence, _ = verdict(played, "6.6.6.6")
        assert level == "warn" and evidence[0] == "VT 7/92 (악성 4 · 의심 3)"

    def test_danger_at_the_high_abuseipdb_threshold(self, played):
        assert played["constants"]["thresholds"]["abuse_danger"] == 75
        assert verdict(played, "7.7.7.7")[0] == "danger" and "AbuseIPDB 75%" in verdict(played, "7.7.7.7")[2]
        assert verdict(played, "7.7.7.4")[0] == "warn"  # 74%

    def test_warn_lists_evidence_and_the_source_that_did_not_answer(self, played):
        assert verdict(played, "3.3.3.3") == (
            "warn", "주의", ["VT 3/92", "블랙리스트 1곳 등재 (조회 불가 1곳)"], ["AbuseIPDB(조회 불가)"],
        )

    def test_estimated_cve_alone_is_warn_even_without_reputation(self, played):
        assert verdict(played, "1.1.1.1") == ("warn", "주의", ["추정 CVE 1건"], ALL_FAILED)

    def test_unknown_when_no_reputation_or_blacklist_source_answered(self, played):
        assert verdict(played, "2.2.2.2") == ("unknown", "판단 불가", [], ALL_FAILED)
        assert played["rules"]["2.2.2.2"]["reason"] == "평판·블랙리스트 소스가 하나도 답하지 않음"

    def test_unknown_for_private_and_reserved_ranges(self, played):
        assert verdict(played, "private")[:2] == ("unknown", "판단 불가")
        assert played["rules"]["private"]["reason"] == "사설 IP라 외부 조회를 하지 않음"
        assert verdict(played, "reserved")[0] == "unknown" and "예약 대역" in played["rules"]["reserved"]["reason"]

    def test_otherwise_no_notable_signal(self, played):
        assert verdict(played, "8.8.8.8") == ("none", "특이 신호 없음", QUIET, [])
        # AbuseIPDB 24% 는 주의 기준(25) 미만, VirusTotal 은 기록이 없다고 답했다.
        assert verdict(played, "4.4.4.4") == ("none", "특이 신호 없음", ["VT 기록 없음", "AbuseIPDB 24%", "블랙리스트 등재 없음"], [])

    def test_sources_without_keys_are_named_as_missing(self, played):
        assert verdict(played, "noKeysQuiet") == ("none", "특이 신호 없음", ["블랙리스트 등재 없음"], NO_KEYS)
        assert verdict(played, "noKeysListed") == ("warn", "주의", ["블랙리스트 1곳 등재 (조회 불가 1곳)"], NO_KEYS)
        assert verdict(played, "skippedSources")[3] == ["VirusTotal(키 없음)", "블랙리스트(IPv6 미지원)"]

    def test_pending_until_every_verdict_source_has_arrived(self, played):
        assert verdict(played, "oneSourceStillComing") == ("pending", "조회 중", [], [])

    def test_screen_does_not_invent_a_verdict_from_odd_replies(self, played):
        garbage = played["rules"]["garbage"]
        assert [entry["level"] for entry in garbage[:3]] == ["pending"] * 3  # null, 글자, 모르는 단계
        assert (garbage[3]["level"], garbage[3]["evidence"], garbage[3]["missing"], garbage[3]["reason"]) == ("danger", [], ["a"], "")

    def test_odd_values_from_outside_do_not_reach_the_text(self, played):
        assert verdict(played, "9.9.9.9")[2][0] == "VT 탐지 1건 (악성 0 · 의심 1)"  # engines 가 숫자가 아니었다
        assert played["hostileAsText"] is True


class TestOneSetOfThresholds:
    def test_thresholds_come_from_the_server_config(self, played, script):
        assert played["constants"]["thresholds"] == {
            "vt_malicious_danger": 5, "abuse_danger": 75, "abuse_danger_with_reporters": 50, "abuse_reporters_min": 5,
            "vt_flagged_warn": 1, "abuse_warn": 25, "dnsbl_listed_warn": 1, "cve_warn": 1,
        }
        # 화면 코드에는 기준값 표가 없다 — 서버 설정(/api/config 의 verdict.thresholds)에서 받아 쓴다.
        assert "const VERDICT_THRESHOLDS" not in script and "ABUSE_SCORE_WARN" not in script
        assert "state.config.verdict.thresholds" in function_body(script, "thresholds")

    def test_screen_only_shows_what_the_server_decided(self, script):
        assert "function signalLevel" not in script
        body = function_body(script, "computeVerdict")
        assert "result.verdict" in body and not re.search(r"[<>]=?\s*\d", body)  # 수치를 비교하지 않는다
        assert "computeVerdict(item.result).level" in function_body(script, "batchNeedsAttention")
        assert "sources" not in function_body(script, "batchNeedsAttention")
        view = function_body(script, "reputationView")
        assert "thresholds().vt_flagged_warn" in view and "thresholds().abuse_warn" in view
        assert "thresholds().abuse_warn" in function_body(script, "buildBatchHead")

    def test_screen_sends_only_the_ip_when_asking(self, script):
        asks = re.findall(r'api\("/api/verdict", \{ method: "POST", body: (\{[^}]*\}) \}\)', script)
        assert asks == ["{ ip: item.result.ip }", "{ ip: result.ip }"]

    def test_attention_filter_is_exactly_danger_or_warn(self, played):
        assert played["attentionMatchesVerdict"] == [True] * 10
        assert played["batchAttention"] == ["6.6.6.6", "5.5.5.5", "3.3.3.3"]


class TestSingleView:
    def test_line_sits_right_under_the_ip(self, played):
        for key in ("singlePending", "singleDanger", "singleWarn", "singleNone", "singleUnknown", "singlePrivate"):
            assert played[key]["after"] == "summary-ip mono" and played[key]["index"] == 1, key

    def test_stays_pending_while_sources_are_arriving(self, played):
        line = played["singlePending"]
        assert (line["level"], line["label"]) == ("pending", "조회 중")
        assert line["evidence"] == "소스가 모두 도착하면 판정합니다."

    def test_danger_and_warn_show_level_in_words_with_evidence(self, played):
        danger, warn = played["singleDanger"], played["singleWarn"]
        assert (danger["level"], danger["label"], danger["badgeLevel"]) == ("danger", "위험", "danger")
        assert danger["evidence"] == "VT 5/92 · AbuseIPDB 0% · 블랙리스트 등재 없음"
        assert (warn["level"], warn["label"]) == ("warn", "주의")
        assert warn["evidence"] == "VT 3/92 · 블랙리스트 1곳 등재 (조회 불가 1곳)"
        assert warn["missing"] == "판정에 빠진 소스: AbuseIPDB(조회 불가)"
        assert warn["text"].startswith("종합 판정: 주의")  # 화면 낭독기에도 무엇의 단계인지 읽힌다

    def test_no_signal_carries_the_disclaimer(self, played):
        line = played["singleNone"]
        assert (line["level"], line["label"]) == ("none", "특이 신호 없음")
        assert line["note"] == "참고용 — 신호가 없다는 뜻이며 안전을 보증하지 않습니다."
        assert line["title"] == played["constants"]["note"]

    def test_unknown_says_why(self, played):
        assert played["singleUnknown"]["label"] == "판단 불가"
        assert played["singleUnknown"]["missing"] == "판정에 빠진 소스: " + ", ".join(ALL_FAILED)
        assert played["singlePrivate"]["label"] == "판단 불가"
        assert played["singlePrivate"]["evidence"] == "사설 IP라 외부 조회를 하지 않음"

    def test_reputation_badges_are_still_there(self, played):
        assert played["singleWarnBadges"] == ["VT 탐지 3/92", "AbuseIPDB 조회 불가"]


class TestBatchColumn:
    def test_column_comes_right_after_the_ip(self, played):
        assert played["batchHead"] == ["ip", "verdict", "status"]

    def test_running_row_says_pending_and_waiting_rows_are_blank(self, played):
        rows = played["batchRunning"]
        assert rows[0][:3] == ["8.8.8.8", "특이 신호 없음", "none"]
        assert rows[1] == ["6.6.6.6", "조회 중", None, None]
        assert all(row[1] == "" for row in rows[2:])

    def test_sorting_mid_run_keeps_unjudged_rows_in_input_order_below(self, played):
        step = played["batchRunningSorted"]
        assert step["sort"] == {"verdict": "descending"}
        assert step["rows"] == ["8.8.8.8", "6.6.6.6", "5.5.5.5", "not-an-ip", "2.2.2.2", "192.168.0.1", "3.3.3.3", "4.4.4.4"]

    def test_every_looked_up_row_gets_a_worded_level_with_evidence_in_the_title(self, played):
        done = {row[0]: row[1:] for row in played["batchDone"]}
        assert done["5.5.5.5"] == ["위험", "danger", "VT 5/92 · AbuseIPDB 0% · 블랙리스트 등재 없음"]
        assert done["6.6.6.6"][:2] == ["주의", "warn"]
        assert done["3.3.3.3"] == ["주의", "warn", "VT 3/92 · 블랙리스트 1곳 등재 (조회 불가 1곳) · 판정에 빠진 소스: AbuseIPDB(조회 불가)"]
        assert done["8.8.8.8"][:2] == ["특이 신호 없음", "none"]
        assert done["2.2.2.2"][:2] == ["판단 불가", "unknown"] and "판정에 빠진 소스" in done["2.2.2.2"][2]
        assert done["192.168.0.1"] == ["판단 불가", "unknown", "사설 IP라 외부 조회를 하지 않음"]
        assert done["not-an-ip"] == ["", None, None]  # 잘못된 입력은 판정할 것이 없다

    def test_reason_cell_still_spans_the_value_columns(self, played):
        assert played["batchSpans"] == [["not-an-ip", "8"], ["192.168.0.1", "8"]]

    def test_sorts_by_severity_both_ways_then_back_to_input_order(self, played):
        first, second, third = played["batchCycle"]
        assert first["sort"] == {"verdict": "descending"} and first["view"] == "정렬: 판정 내림차순"
        assert first["ips"] == ["5.5.5.5", "6.6.6.6", "3.3.3.3", "8.8.8.8", "4.4.4.4", "2.2.2.2", "192.168.0.1", "not-an-ip"]
        assert second["sort"] == {"verdict": "ascending"} and second["view"] == "정렬: 판정 오름차순"
        assert second["ips"] == ["2.2.2.2", "192.168.0.1", "8.8.8.8", "4.4.4.4", "6.6.6.6", "3.3.3.3", "5.5.5.5", "not-an-ip"]
        assert third["sort"] == {} and third["ips"][0] == "8.8.8.8"


class TestExport:
    def test_single_json_gains_a_verdict_and_nothing_else_changes(self, played):
        export = played["singleExport"]
        assert export["keys"] == ["ip", "ip_class", "looked_up_at", "verdict", "traits", "active_scan", "sources"]
        assert export["sourcesSame"] is True
        assert export["verdict"] == {
            "level": "warn", "label": "주의", "reason": "",
            "evidence": ["VT 3/92", "블랙리스트 1곳 등재 (조회 불가 1곳)"], "missing": ["AbuseIPDB(조회 불가)"],
            "thresholds": played["constants"]["thresholds"], "note": played["constants"]["note"],
        }

    def test_single_csv_starts_with_verdict_rows(self, played):
        rows = played["singleCsv"]
        assert rows[0] == ["ip", "source", "origin", "cached", "fetched_at", "status", "field", "value"]  # 열은 그대로
        assert [[row[0], row[1], row[2], row[5], row[6], row[7]] for row in rows[1:]] == [
            ["3.3.3.3", "verdict", "derived", "warn", "label", "주의"],
            ["3.3.3.3", "verdict", "derived", "warn", "evidence", "VT 3/92"],
            ["3.3.3.3", "verdict", "derived", "warn", "evidence", "블랙리스트 1곳 등재 (조회 불가 1곳)"],
            ["3.3.3.3", "verdict", "derived", "warn", "missing", "AbuseIPDB(조회 불가)"],
        ]

    def test_batch_json_has_a_verdict_per_ip(self, played):
        levels = [[row[0], row[1], row[2]] for row in played["batchJson"]]
        assert levels == [
            ["8.8.8.8", "none", "특이 신호 없음"], ["6.6.6.6", "warn", "주의"], ["5.5.5.5", "danger", "위험"],
            ["2.2.2.2", "unknown", "판단 불가"], ["192.168.0.1", "unknown", "판단 불가"], ["3.3.3.3", "warn", "주의"],
            ["4.4.4.4", "none", "특이 신호 없음"],
        ]
        assert played["batchJson"][5][3:5] == [["VT 3/92", "블랙리스트 1곳 등재 (조회 불가 1곳)"], ["AbuseIPDB(조회 불가)"]]
        assert played["batchJson"][4][5] == "사설 IP라 외부 조회를 하지 않음"
        assert played["batchJsonExtras"] == {"thresholds": played["constants"]["thresholds"], "note": played["constants"]["note"]}

    def test_batch_csv_has_verdict_rows_per_ip(self, played):
        rows = played["batchCsv"]
        labels = [[row[0], row[2], row[4]] for row in rows if row[3] == "label"]
        assert labels == [
            ["8.8.8.8", "none", "특이 신호 없음"], ["6.6.6.6", "warn", "주의"], ["5.5.5.5", "danger", "위험"],
            ["2.2.2.2", "unknown", "판단 불가"], ["192.168.0.1", "unknown", "판단 불가"], ["3.3.3.3", "warn", "주의"],
            ["4.4.4.4", "none", "특이 신호 없음"],
        ]
        assert ["3.3.3.3", "derived", "warn", "missing", "AbuseIPDB(조회 불가)"] in rows
        assert ["192.168.0.1", "derived", "unknown", "reason", "사설 IP라 외부 조회를 하지 않음"] in rows


class TestServerStatus:
    def test_normally_just_a_dot_with_text_for_screen_readers(self, played, call_page):
        for key in ("statusAtStart", "statusConnected"):
            assert played[key] == {"state": "ok", "title": "서버 연결됨", "text": "서버 연결됨", "alertHidden": True, "alertText": ""}
        status = re.search(r'<p id="status"[^>]*>(.*?)</p>', call_page, re.S)
        assert 'role="status"' in status.group(0)
        assert 'class="status-dot" aria-hidden="true"' in status.group(1)
        assert '<span id="status-text" class="sr-only">' in status.group(1)  # 글자는 화면에 보이지 않는다

    def test_lost_connection_raises_a_visible_alert_and_keeps_checking(self, played, call_page):
        assert played["statusDown"] == {"state": "error", "title": DOWN, "text": DOWN, "alertHidden": False, "alertText": DOWN}
        assert played["recheckScheduled"] is True
        assert played["statusStillDown"]["alertHidden"] is False
        assert re.search(r'<div id="server-alert" class="server-alert" role="alert" hidden>', call_page)

    def test_lookup_that_never_reached_the_server_ends_as_unknown_not_pending(self, played):
        line = played["verdictWhileDown"]
        assert (line["level"], line["label"]) == ("unknown", "판단 불가")
        # 화면이 대신 계산하지 않는다 — 판정을 받지 못했다고 적는다.
        assert line["evidence"] == "서버에서 판정을 받지 못함" and line["missing"] is None

    def test_alert_goes_away_when_the_server_is_back(self, played):
        assert played["statusBack"] == {"state": "ok", "title": "서버 연결됨", "text": "서버 연결됨", "alertHidden": True, "alertText": ""}
        assert played["recheckStopped"] is True

    def test_a_server_that_answers_but_rejects_asks_for_a_reload(self, played):
        rejected = played["statusRejected"]
        assert rejected["state"] == "error" and rejected["alertHidden"] is False
        assert rejected["alertText"] == "서버가 요청을 거부했습니다 (세션 토큰이 올바르지 않음). 페이지를 새로고침하세요."

    def test_a_slow_source_is_not_taken_for_a_lost_connection(self, script):
        body = function_body(script, "api")
        assert "if (!aborted) markServer(false)" in body and "markServer(true)" in body


class TestTopBar:
    def test_header_keeps_only_title_form_mode_badge_and_status_dot(self, call_page):
        header = re.search(r'<header class="topbar">(.*?)</header>', call_page, re.S).group(1)
        for needle in ("IPScope</button></h1>", 'id="ip-input"', 'id="lookup-button"', 'id="active-toggle"', 'id="scan-scope"',
                       'id="mode-badge" class="badge badge-mode">패시브 전용', 'id="status"'):
            assert needle in header, needle
        assert "legend" not in header and "실시간 · 내 스캔" not in header and "서버 연결" not in header.replace("서버 연결 확인 중…", "")

    def test_legend_moved_next_to_the_result_cards(self, call_page):
        cards = call_page[call_page.index('<div class="cards">'):]
        legend = re.search(r'<ul class="legend"[^>]*>(.*?)</ul>', cards, re.S).group(1)
        assert "실시간 · 내 스캔" in legend and "캐시 · 제3자" in legend
        assert call_page.count('class="legend"') == 1
        assert cards.index('class="legend"') < cards.index('id="card-ports"')

    def test_top_bar_wraps_instead_of_overflowing(self, css):
        topbar = re.search(r"\.topbar\s*\{([^}]*)\}", css).group(1)
        assert "flex-wrap: wrap" in topbar
        assert re.search(r"\.querybar input\[type=\"text\"\]\s*\{[^}]*min-width: 0", css)


class TestStyle:
    def test_levels_differ_by_more_than_colour(self, css):
        # 단계 이름은 글자로 들어가고(위 테스트), 테두리 모양도 단계마다 다르다.
        assert "border-width: 2px" in re.search(r'\.verdict-level\[data-level="danger"\]\s*\{([^}]*)\}', css).group(1)
        assert "border-style: dashed" in re.search(r'\.verdict-level\[data-level="unknown"\],\s*\.verdict-level\[data-level="pending"\]\s*\{([^}]*)\}', css).group(1)

    def test_no_signal_is_not_painted_green(self, css):
        base = re.search(r"\.verdict-level\s*\{([^}]*)\}", css).group(1)
        assert "var(--ok)" not in base and "active" not in base
        assert '.verdict-level[data-level="none"]' not in css  # 기본(중립) 모양을 그대로 쓴다

    def test_danger_colours_are_defined_for_light_and_dark(self, css):
        dark = css[css.index("@media (prefers-color-scheme: dark)"):css.index("* {")]
        light = css[:css.index("@media (prefers-color-scheme: dark)")]
        for block in (light, dark):
            assert "--danger-fg:" in block and "--danger-bg:" in block


class TestSafety:
    def test_no_html_sinks_or_inline_style_in_script(self, script):
        for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", ".style.", '"style"', "cssText", "eval("):
            assert word not in script, word

    def test_page_has_no_inline_script_style_or_handlers(self, call):
        response = call("GET", "/", token=None)
        page = response.get_data(as_text=True)
        assert "<script>" not in page and "<style" not in page and " style=" not in page
        assert not re.search(r"\son[a-z]+=", page)
        assert len(re.findall(r"<script", page)) == 3
        assert response.headers["Content-Security-Policy"].startswith("default-src 'self'")

    def test_verdict_is_computed_on_the_server(self, script):
        assert (ROOT / "verdict.py").exists()
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        assert '@app.post("/api/verdict")' in app and "verdict_module.compute(ip_class, fetched, sources.enabled())" in app and "fetched = ledger.get(ip)" in app
        assert script.count('"/api/verdict"') == 2

    def test_readme_explains_the_verdict_and_its_limits(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("종합 판정", "위험", "특이 신호 없음", "판단 불가", "참고용", "안전을 보증하지 않습니다"):
            assert needle in readme, needle
