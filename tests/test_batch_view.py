"""일괄 조회 표: 줄바꿈, 열 머리글 정렬, "주의 항목만 보기" 필터.

화면 코드(static/app.js)를 node 에서 가짜 DOM·가짜 서버 응답으로 그대로 돌려 본다
(tests/batch_view_scenarios.js). 서버 쪽은 바뀐 것이 없다 — 표를 보는 방법만 바뀌었다.
"""
import json
import re
import shutil
import subprocess

import pytest

from conftest import ROOT

NODE = shutil.which("node")
INPUT_ORDER = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "not-an-ip", "100.1.1.1", "45.33.32.156", "192.168.0.1", "2.2.2.2", "4.4.4.4"]
# 값이 없는 줄(잘못된 입력·기록 없음·사설 IP·조회 불가)은 방향과 상관없이 맨 아래, 입력 순서대로.
NO_PORTS = ["not-an-ip", "100.1.1.1", "192.168.0.1", "2.2.2.2"]
NO_BLACKLIST = NO_PORTS
NO_VT = NO_PORTS
NO_ABUSE = ["not-an-ip", "192.168.0.1", "2.2.2.2"]
LOOKED_UP = [ip for ip in INPUT_ORDER if ip != "not-an-ip"]
ATTENTION = {"1.1.1.1", "9.9.9.9", "100.1.1.1", "45.33.32.156"}


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run([NODE, str(ROOT / "tests" / "batch_view_scenarios.js")], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def script():
    return (ROOT / "static" / "app.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def css():
    return (ROOT / "static" / "style.css").read_text(encoding="utf-8")


def function_body(script, name):
    start = script.index(f"function {name}(")
    return script[start : script.index("\n}\n", start)]


def css_rule(css, selector):
    match = re.search(r"(?:^|\n)" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, selector
    return match.group(1)


class TestHeader:
    def test_sortable_columns_are_real_buttons_in_column_headers(self, played):
        head = {entry["column"]: entry for entry in played["head"]}
        assert list(head) == ["ip", "verdict", "status", "asn", "country", "ports", "cves", "dnsbl", "virustotal", "abuseipdb", "detail"]
        assert all(entry["scope"] == "col" for entry in head.values())
        sortable = {column for column, entry in head.items() if entry["button"] == "button"}  # <button type="button">: Enter·Space 로 눌린다
        assert sortable == {"ip", "verdict", "ports", "cves", "dnsbl", "virustotal", "abuseipdb"}
        assert head["virustotal"]["text"] == "VT 탐지" and head["abuseipdb"]["text"] == "AbuseIPDB 점수"

    def test_nothing_is_sorted_at_first(self, played):
        assert played["started"] == {"ips": INPUT_ORDER, "sort": {}, "view": "정렬: 입력 순서", "status": "9개 중 0개 완료"}

    def test_filter_hint_states_the_criteria(self, played):
        assert played["hint"] == "VirusTotal 탐지 1건 이상 · AbuseIPDB 25% 이상 · 블랙리스트 등재 · 추정 CVE 있음"


class TestSorting:
    @pytest.mark.parametrize(
        "key, label, first, second",
        [
            ("ip", "IP", ("ascending", ["1.1.1.1", "2.2.2.2", "4.4.4.4", "8.8.8.8", "9.9.9.9", "45.33.32.156", "100.1.1.1", "192.168.0.1", "not-an-ip"]),
             ("descending", ["192.168.0.1", "100.1.1.1", "45.33.32.156", "9.9.9.9", "8.8.8.8", "4.4.4.4", "2.2.2.2", "1.1.1.1", "not-an-ip"])),
            ("ports", "포트 수", ("descending", ["1.1.1.1", "8.8.8.8", "45.33.32.156", "4.4.4.4", "9.9.9.9"] + NO_PORTS),
             ("ascending", ["9.9.9.9", "45.33.32.156", "4.4.4.4", "8.8.8.8", "1.1.1.1"] + NO_PORTS)),
            ("cves", "추정 CVE 수", ("descending", ["1.1.1.1", "8.8.8.8", "9.9.9.9", "45.33.32.156", "4.4.4.4"] + NO_PORTS),
             ("ascending", ["8.8.8.8", "9.9.9.9", "45.33.32.156", "4.4.4.4", "1.1.1.1"] + NO_PORTS)),
            ("dnsbl", "블랙리스트 등재 수", ("descending", ["45.33.32.156", "8.8.8.8", "1.1.1.1", "9.9.9.9", "4.4.4.4"] + NO_BLACKLIST),
             ("ascending", ["8.8.8.8", "1.1.1.1", "9.9.9.9", "4.4.4.4", "45.33.32.156"] + NO_BLACKLIST)),
            ("virustotal", "VirusTotal 탐지 수", ("descending", ["9.9.9.9", "8.8.8.8", "1.1.1.1", "45.33.32.156", "4.4.4.4"] + NO_VT),
             ("ascending", ["8.8.8.8", "1.1.1.1", "45.33.32.156", "4.4.4.4", "9.9.9.9"] + NO_VT)),
            ("abuseipdb", "AbuseIPDB 점수", ("descending", ["100.1.1.1", "45.33.32.156", "4.4.4.4", "9.9.9.9", "1.1.1.1", "8.8.8.8"] + NO_ABUSE),
             ("ascending", ["8.8.8.8", "1.1.1.1", "9.9.9.9", "45.33.32.156", "4.4.4.4", "100.1.1.1"] + NO_ABUSE)),
        ],
    )
    def test_each_column_sorts_both_ways_then_returns_to_input_order(self, played, key, label, first, second):
        steps = played["cycles"][key]
        words = {"ascending": "오름차순", "descending": "내림차순"}
        for step, (direction, order) in zip(steps, (first, second)):
            assert step["ips"] == order
            assert step["sort"] == {key: direction}  # aria-sort 는 정렬된 열 하나에만 있다
            assert step["view"] == f"정렬: {label} {words[direction]}"
        assert steps[2]["ips"] == INPUT_ORDER and steps[2]["sort"] == {} and steps[2]["view"] == "정렬: 입력 순서"

    def test_ip_sorts_numerically_not_as_text(self, played):
        assert played["ipOrder"] == ["9.9.9.9", "9.9.9.10", "45.33.32.156", "100.1.1.1", "::1", "2001:db8::2", "2001:db8::10"]
        keys = played["ipKeys"]
        assert keys[:3] == ["4009009009009", "4045033032156", "4100001001001"]
        assert keys[4] == "6" + "0" * 20 + "ffff01020304"  # ::ffff:1.2.3.4
        assert keys[6:] == [None] * 5  # IP가 아닌 입력은 값이 없다 → 맨 아래

    def test_switching_columns_moves_aria_sort(self, played):
        assert played["switched"]["sort"] == {"abuseipdb": "descending"}

    def test_unknown_values_are_not_treated_as_zero(self, played):
        empty = {"ports": None, "cves": None, "dnsbl": None, "dnsblFailed": None, "virustotal": None, "vtMalicious": None, "abuseipdb": None}
        # 결과 없음 · 사설 IP · 소스 미도착 · 형식이 다른 값(문자열 숫자) · 분석 전/실패한 소스
        assert played["metricsOfOddData"] == [[empty, False]] * 5

    def test_sorting_never_reorders_the_underlying_items(self, played, script):
        assert played["itemOrderUntouched"] == INPUT_ORDER
        body = function_body(script, "batchVisibleRows")
        assert "batch.items.map(" in body and "batch.items.sort" not in script


class TestFilter:
    def test_keeps_only_rows_meeting_any_criterion(self, played):
        view = played["filteredAndSorted"]
        # 1.1.1.1 추정 CVE · 9.9.9.9 VT 탐지 3 · 100.1.1.1 AbuseIPDB 딱 25 · 45.33.32.156 블랙리스트 등재
        assert view["ips"] == ["100.1.1.1", "45.33.32.156", "9.9.9.9", "1.1.1.1"] and set(view["ips"]) == ATTENTION
        assert view["sort"] == {"abuseipdb": "descending"}  # 필터를 켜도 정렬은 그대로
        assert view["view"] == "정렬: AbuseIPDB 점수 내림차순 · 주의 항목 4개만 표시 (전체 9개)"
        assert played["attentionFlags"] == ["true"] * 4

    def test_just_below_the_abuseipdb_threshold_is_not_attention(self, played):
        assert "4.4.4.4" not in played["filteredAndSorted"]["ips"]  # 24%
        assert played["cells"]["100.1.1.1"][8] == "25%" and played["cells"]["45.33.32.156"][8] == "24%"

    def test_threshold_is_the_same_constant_the_badge_uses(self, script):
        # 필터·뱃지·판정이 모두 VERDICT_THRESHOLDS 한 곳의 값을 쓴다 (tests/test_verdict.py 가 더 자세히 본다).
        assert "signalLevel(" in function_body(script, "batchNeedsAttention")
        assert "atLeast(metrics.abuseipdb, T.abuseWarn)" in function_body(script, "signalLevel")
        assert "data.score >= VERDICT_THRESHOLDS.abuseWarn" in function_body(script, "reputationView")
        assert "ABUSE_SCORE_WARN" not in script

    def test_detail_opens_the_row_that_was_clicked(self, played):
        detail = played["detail"]
        assert detail["ip"] == "9.9.9.9" and detail["selected"] == ["9.9.9.9"]
        assert detail["view"]["sort"] == {"ip": "descending"} and detail["view"]["ips"] == ["100.1.1.1", "45.33.32.156", "9.9.9.9", "1.1.1.1"]

    def test_new_batch_starts_unsorted_and_unfiltered(self, played):
        again = played["restarted"]
        assert again["ips"] == ["8.8.8.8", "1.1.1.1"] and again["sort"] == {} and again["checked"] is False
        assert again["view"] == "정렬: 입력 순서"


class TestWhileRunning:
    def test_sort_can_be_turned_on_before_any_value_arrives(self, played):
        step = played["sortedWhileFirstRunning"]
        assert step["ips"] == INPUT_ORDER and step["sort"] == {"ports": "descending"} and step["status"] == "9개 중 0개 완료"

    def test_filter_with_no_match_yet_shows_a_placeholder_row(self, played):
        step = played["filteredWhileNothingMatches"]
        assert step["ips"] == [] and step["view"].endswith("주의 항목 0개만 표시 (전체 9개)")
        assert step["empty"] == [["batch-empty", "아직 주의 항목에 해당하는 IP가 없습니다. 조회가 진행 중입니다.", "11"]]

    def test_rows_take_their_place_as_results_arrive(self, played):
        assert played["midRunFiltered"]["ips"] == ["1.1.1.1"] and played["midRunFiltered"]["status"] == "9개 중 2개 완료"
        # 필터를 끄면 전체가 돌아오고, 값이 온 줄만 정렬돼 위로 간다. 아직 조회 전인 줄은 입력 순서로 아래에.
        assert played["midRunSorted"]["ips"] == ["1.1.1.1", "8.8.8.8"] + INPUT_ORDER[2:]
        assert played["midRunAfterThird"]["ips"] == ["1.1.1.1", "8.8.8.8", "9.9.9.9"] + INPUT_ORDER[3:]
        assert played["midRunAscending"]["ips"] == ["9.9.9.9", "8.8.8.8", "1.1.1.1"] + INPUT_ORDER[3:]
        assert played["midRunAscending"]["sort"] == {"ports": "ascending"}

    def test_lookup_finishes_normally_with_sort_and_filter_in_play(self, played):
        done = played["finishedAscending"]
        assert played["running"] is False and done["status"].startswith("9개 중 8개 조회 완료")
        assert done["ips"] == ["9.9.9.9", "45.33.32.156", "4.4.4.4", "8.8.8.8", "1.1.1.1"] + NO_PORTS
        assert played["scanRequests"] == 0  # 일괄 조회는 여전히 패시브 전용

    def test_header_is_built_once_so_keyboard_focus_survives_redraws(self, script):
        assert "buildBatchHead" not in function_body(script, "renderBatch")
        assert script.count("buildBatchHead()") == 2  # 정의 + 시작할 때 한 번
        head = function_body(script, "renderBatchHead")
        assert "replaceChildren" not in head and 'setAttribute("aria-sort"' in head and 'removeAttribute("aria-sort")' in head


class TestExportIgnoresTheView:
    def test_export_is_disabled_while_running(self, played):
        assert played["exportDisabledWhileRunning"] == [True, True]

    @pytest.mark.parametrize("name", ["exportWhileFiltered", "exportUnfiltered"])
    def test_json_and_csv_hold_every_looked_up_ip_in_input_order(self, played, name):
        export = played[name]
        assert export["jsonIps"] == LOOKED_UP and export["count"] == 8 and export["csvIps"] == LOOKED_UP

    def test_export_reads_items_not_the_view(self, script):
        body = function_body(script, "batchResults")
        assert "state.batch.items" in body and "batchView" not in body and "batchVisibleRows" not in body


class TestCells:
    def test_blacklist_and_status_break_between_phrases_only(self, played):
        assert played["dnsblLines"] == [["muted nowrap", "등재 아님"], ["muted small nowrap", "조회 불가 1곳"]]
        assert played["statusLines"] == [["ok nowrap", "완료"], ["unavailable nowrap", "4개 소스 조회 불가"]]
        assert played["cells"]["45.33.32.156"][6] == "등재 2곳"

    def test_blacklist_with_no_answer_at_all_is_not_called_clean(self, played):
        assert played["cells"]["100.1.1.1"][6] == "조회 불가 2곳"

    def test_reputation_has_one_column_per_source(self, played):
        row = played["cells"]["1.1.1.1"]
        assert row[5:9] == ["2건", "등재 아님조회 불가 1곳", "0/94", "3%"]
        assert played["cells"]["2.2.2.2"][4:9] == ["조회 불가"] * 5
        assert played["cells"]["100.1.1.1"][7] == "기록 없음"

    def test_rows_without_values_spread_their_reason_across_the_value_columns(self, played):
        # 잘못된 입력·사설 IP: IP | (판정) | 사유(colspan 8) | 자세히
        assert played["cells"]["192.168.0.1"] == ["192.168.0.1", "사설 IP — 외부 조회 생략", "자세히"]
        assert len(played["invalidRow"]) == 3 and played["wideCells"] == {"not-an-ip": "8", "192.168.0.1": "8", "8.8.8.8": None}

    def test_css_keeps_korean_words_whole_and_lets_the_table_scroll(self, css):
        cells = css_rule(css, ".batch-table th,\n.batch-table td")
        assert "word-break: keep-all" in cells
        assert "white-space: nowrap" in css_rule(css, ".nowrap")
        assert "overflow-x: auto" in css_rule(css, ".table-wrap")
        assert re.search(r"min-width: \d+rem", css_rule(css, ".batch-table"))  # 좁은 화면에서는 줄어드는 대신 스크롤
        for direction in ("ascending", "descending"):
            assert f'th[aria-sort="{direction}"] .sort-indicator::after' in css
        assert ".sort-button:focus-visible" in css


class TestSafety:
    def test_external_strings_reach_the_page_as_text(self, played):
        assert played["hostileAsText"] is True  # <img onerror=…> 가 글자 그대로 칸에 들어 있다
        assert played["invalidRow"][1] == '올바른 IP 주소가 아닙니다 <img src=x onerror="alert(1)">'

    def test_no_html_sinks_or_inline_style_in_script(self, script):
        for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", ".style.", '"style"', "cssText", "eval("):
            assert word not in script, word

    def test_page_has_no_inline_script_style_or_handlers(self, call):
        response = call("GET", "/", token=None)
        page = response.get_data(as_text=True)
        assert "<script>" not in page and "<style" not in page and " style=" not in page
        assert not re.search(r"\son[a-z]+=", page)
        assert len(re.findall(r"<script", page)) == 2  # retry.js, app.js — 정적 파일만
        assert response.headers["Content-Security-Policy"].startswith("default-src 'self'")
        for needle in ('id="batch-head"', 'id="batch-attention" type="checkbox"', 'for="batch-attention"', "주의 항목만 보기",
                       'id="batch-view-status"', 'role="status"', 'class="table-wrap"'):
            assert needle in page, needle

