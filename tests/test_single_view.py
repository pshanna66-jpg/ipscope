"""단일 조회 화면: 짧은 시각 표기, 사설 IP·예약 대역 결과 정리.

화면 코드(static/app.js)를 node 에서 가짜 DOM·가짜 서버 응답으로 그대로 돌려 본다
(tests/single_view_scenarios.js). 서버 쪽은 바뀐 것이 없다 — 분류와 생략은 전과 같이 서버가 한다.
"""
import json
import os
import shutil
import subprocess

import pytest

from conftest import ROOT

NODE = shutil.which("node")
PASSIVE_CARDS = ["card-cve", "card-reputation", "card-dnsbl", "card-rdap"]
ALL_SIX = "Shodan InternetDB, RDAP, ip-api, DNSBL, VirusTotal, AbuseIPDB"
SUMMARY_LABELS = ["ASN", "ISP", "Org", "국가", "호스팅 여부", "역DNS", "네트워크", "호스트명", "태그"]


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run(
        [NODE, str(ROOT / "tests" / "single_view_scenarios.js")],
        capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="Asia/Seoul"),
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def script():
    return (ROOT / "static" / "app.js").read_text(encoding="utf-8")


def function_body(script, name):
    start = script.index(f"function {name}(")
    return script[start : script.index("\n}\n", start)]


class TestTimeFormat:
    def test_today_is_hours_and_minutes_only(self, played):
        assert played["times"]["today"] == "07:11" and played["times"]["midnight"] == "00:05"

    def test_other_days_carry_month_and_day(self, played):
        times = played["times"]
        assert times["yesterday"] == "12. 13. 23:33"
        assert times["singleDigits"] == "1. 5. 09:07"
        assert times["lastYear"] == "12. 14. 07:11"  # 같은 날짜라도 해가 다르면 오늘이 아니다

    def test_exact_time_has_date_and_seconds(self, played):
        assert played["times"]["exact"] == "2026. 12. 13. 23:33:05"
        assert played["times"]["exactPadded"] == "2026. 1. 5. 09:07:03"

    def test_relative_time(self, played):
        assert played["times"]["ages"] == ["방금 전", "1분 전", "1분 전", "1분 전", "3시간 20분 전", "23시간 59분 전", "1일 전", "3일 전"]
        assert played["times"]["future"] == "방금 전"  # 서버 시계가 조금 앞서도 이상한 말을 하지 않는다

    def test_unreadable_values_show_nothing(self, played):
        assert played["times"]["bad"] == ["", True, "", ""]

    def test_cached_badge_is_short_with_age_and_exact_title(self, played):
        expected = played["expected"]
        for card in ("ports", "cve"):
            badge = played["publicBadges"][card][0]
            assert badge["text"] == f"로컬 캐시 · Shodan InternetDB · {expected['cachedShort']} 조회 (3시간 전)"
            assert badge["title"] == f"{expected['cachedExact']} 조회" and badge["cached"] == "true"
        assert "초" not in played["publicBadges"]["ports"][0]["text"]

    def test_fresh_badge_is_short_without_age(self, played):
        badge = played["publicBadges"]["rdap"][0]
        assert badge["text"] == f"제3자 · RDAP · {played['expected']['freshShort']}"
        assert badge["title"] == f"{played['expected']['freshExact']} 조회" and badge["cached"] is None

    def test_scan_badge_follows_the_same_rule(self, played):
        badge = played["privateScanMeta"][0]
        assert badge == {"text": f"실시간 · 내 스캔 · {played['scanFresh']['short']}", "title": f"{played['scanFresh']['exact']} 스캔"}

    def test_cache_bar_is_short_with_age_and_exact_title(self, played):
        bar, expected = played["cacheBar"], played["expected"]
        assert bar["hidden"] is False
        assert bar["text"] == f"저장해 둔 결과를 표시 중입니다 — Shodan InternetDB, VirusTotal · {expected['cachedShort']} 조회 (3시간 전)"
        assert bar["title"] == f"가장 오래된 결과: {expected['cachedExact']} 조회"

    def test_export_keeps_the_servers_timestamps(self, played, script):
        assert played["exportTimes"] == {"internetdb": played["given"]["cached"], "rdap": played["given"]["fresh"], "csvHasIso": True}
        for name in ("buildExportObject", "csvLines", "exportFileName"):
            body = function_body(script, name)
            assert "formatShortTime" not in body and "formatExactTime" not in body and "formatAge" not in body

    def test_old_long_formats_are_gone(self, script):
        assert "toLocaleTimeString" not in script and "formatDateTime" not in script


class TestPublicIpIsUnchanged:
    def test_every_card_is_still_shown_per_source(self, played):
        public = played["public"]
        assert public["visible"] == ["card-ports"] + PASSIVE_CARDS and public["hidden"] == ["card-pivot"]
        assert public["notice"] is None

    def test_summary_keeps_placeholders_for_missing_values(self, played):
        summary = played["public"]["summary"]
        assert summary["labels"] == SUMMARY_LABELS
        assert summary["values"].count("—") == 5  # ip-api 가 실패해 못 채운 항목들

    def test_source_status_lists_each_source(self, played):
        assert played["public"]["summary"]["status"] == [
            ["Shodan InternetDB", "완료 (캐시)"],
            ["RDAP", "완료"],
            ["ip-api", "조회 불가 (HTTP 503)"],
            ["DNSBL", "완료"],
            ["VirusTotal", "완료 (캐시)"],
            ["AbuseIPDB", "키 없음 · 외부 링크"],
        ]

    def test_cards_show_their_own_state(self, played):
        cards = played["publicCards"]
        assert "API 키 없음 — 외부 링크로 확인" in cards["reputation"] and "탐지 0/92" in cards["reputation"]
        assert cards["cve"] == "버전에서 추정된 취약점이 없습니다."

    def test_cards_come_back_after_a_private_lookup(self, played):
        assert played["publicAgain"] == {"visible": ["card-ports"] + PASSIVE_CARDS, "notice": None, "labels": 9}


class TestPrivateAndReserved:
    @pytest.mark.parametrize(
        "name, notice, status, badge",
        [
            ("private", "외부 조회 생략 — 사설 IP라 패시브 소스 6개를 조회하지 않았습니다. 내부 IP는 밖으로 나가지 않았습니다.", "생략 — 사설 IP", "사설 IP"),
            ("reserved", "외부 조회 생략 — 루프백·링크로컬·멀티캐스트·예약 대역이라 패시브 소스 6개를 조회하지 않았습니다.", "생략 — 예약 대역", "루프백·예약 대역"),
        ],
    )
    def test_passive_only_result_is_one_notice_and_a_short_summary(self, played, name, notice, status, badge):
        screen = played[name]
        assert screen["notice"] == notice  # 생략된 카드 4장을 대신하는 한 줄
        assert screen["visible"] == [] and set(PASSIVE_CARDS) <= set(screen["hidden"])
        summary = screen["summary"]
        assert summary["labels"] == [] and summary["values"] == []  # "—" 9줄이 없다
        assert summary["status"] == [["패시브 소스 6개", status]] and summary["statusTitles"] == [ALL_SIX]
        assert summary["badges"] == [badge]
        assert screen["exportReady"] is True

    def test_count_covers_only_sources_that_would_have_been_queried(self, played):
        without_keys = played["privateWithoutKeys"]
        assert "패시브 소스 4개를 조회하지 않았습니다" in without_keys["notice"]
        assert without_keys["status"] == [["패시브 소스 4개", "생략 — 사설 IP"]]

    def test_export_still_lists_every_skipped_source(self, played):
        assert played["privateExport"] == {name: "private_ip" for name in ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"]}

    def test_private_ip_with_active_scan_keeps_ports_and_pivot(self, played):
        screen = played["privateScan"]
        assert screen["visible"] == ["card-ports", "card-pivot"] and screen["hidden"] == PASSIVE_CARDS
        assert screen["notice"].endswith("내부 IP는 밖으로 나가지 않았고, 능동 스캔만 실행합니다(내부망 대상).")
        assert screen["summary"]["status"] == [["패시브 소스 6개", "생략 — 사설 IP"], ["내 스캔", "완료"]]
        assert screen["summary"]["badges"] == ["사설 IP", "능동 스캔 수행"]
        assert screen["ports"].startswith("22ssh") and "Shodan" not in screen["ports"]  # 생략 문구를 카드 안에서 되풀이하지 않는다
        assert "SSH 호스트 키 · 포트 22" in played["privateScanPivot"] and "aa:bb:cc" in played["privateScanPivot"]

    def test_refused_scan_on_reserved_range_is_part_of_the_notice(self, played):
        screen = played["reservedScanRefused"]
        assert screen["visible"] == []
        assert screen["notice"].endswith("능동 스캔도 루프백·예약 대역에는 실행할 수 없어 건너뛰었습니다.")
        assert played["scanRequests"] == 1  # 사설 IP 때 확인 창을 거친 한 번뿐. 예약 대역은 요청조차 나가지 않는다

    def test_classification_comes_from_the_server(self, script):
        body = function_body(script, "passiveSkipped")
        assert "state.result.ip_class" in body and "192.168" not in script and "startsWith(\"10.\")" not in script


class TestSafety:
    def test_external_strings_reach_the_page_as_text(self, played):
        assert played["hostileAsText"] is True and played["bannerAsText"] is True
        assert 'Google <img src=x onerror="alert(1)">' in played["public"]["summary"]["values"]

    def test_no_html_sinks_or_inline_style_in_script(self, script):
        for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", ".style.", '"style"', "cssText", "eval("):
            assert word not in script, word

    def test_page_is_unchanged_and_has_nothing_inline(self, call):
        page = call("GET", "/", token=None).get_data(as_text=True)
        assert "<script>" not in page and "<style" not in page and " style=" not in page
        for needle in ('id="notice"', 'id="cache-text"', 'id="card-cve"', 'id="card-reputation"', 'id="card-dnsbl"', 'id="card-rdap"'):
            assert needle in page

