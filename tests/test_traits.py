"""IP 특징 배지 (traits.py): Tor 출구, VPN/프록시, 스캐너, CDN, 호스팅, 모바일망, 사설·예약, 국가.

서버가 직접 받아 온 소스 결과에서만 뽑고, 종합 판정에는 영향을 주지 않는다. 화면은 받은 것을 글자로 보여 주기만 한다.
"""
import json
import os
import shutil
import subprocess

import pytest

import sources
import traits
import verdict
from conftest import ROOT

NODE = shutil.which("node")
HOSTILE = '<img src=x onerror="alert(1)">'
IP = "8.8.8.8"


def ok(data):
    return {"ok": True, "data": data}


def keys(found, ip_class="public"):
    return [trait["key"] for trait in traits.compute(ip_class, found)]


class TestRules:
    def test_nothing_known_means_no_badges(self):
        assert traits.compute("public", {}) == []
        assert keys({"ipapi": ok({"proxy": False, "hosting": False, "mobile": False}), "internetdb": ok({"tags": []}), "abuseipdb": ok({"is_tor": False})}) == []

    def test_private_and_reserved_come_from_the_address_alone(self):
        assert traits.compute("private", {"ipapi": ok({"proxy": True})}) == [{"key": "private", "label": "내부망(사설)", "tone": "neutral", "basis": []}]
        assert keys({}, "reserved") == ["reserved"]

    @pytest.mark.parametrize(
        "found, expected, basis",
        [
            ({"abuseipdb": ok({"is_tor": True})}, "tor", ["AbuseIPDB"]),
            ({"internetdb": ok({"tags": ["TOR"]})}, "tor", ["Shodan InternetDB"]),
            ({"ipapi": ok({"proxy": True})}, "vpn", ["ip-api"]),
            ({"internetdb": ok({"tags": ["vpn"]})}, "vpn", ["Shodan InternetDB"]),
            ({"internetdb": ok({"tags": ["proxy"]})}, "vpn", ["Shodan InternetDB"]),
            ({"internetdb": ok({"tags": ["scanner"]})}, "scanner", ["Shodan InternetDB"]),
            ({"internetdb": ok({"tags": ["cdn"]})}, "cdn", ["Shodan InternetDB"]),
            ({"abuseipdb": ok({"is_whitelisted": True})}, "cdn", ["AbuseIPDB"]),
            ({"abuseipdb": ok({"usage_type": "Content Delivery Network"})}, "cdn", ["AbuseIPDB"]),
            ({"ipapi": ok({"hosting": True})}, "hosting", ["ip-api"]),
            ({"internetdb": ok({"tags": ["cloud"]})}, "hosting", ["Shodan InternetDB"]),
            ({"abuseipdb": ok({"usage_type": "Data Center/Web Hosting/Transit"})}, "hosting", ["AbuseIPDB"]),
            ({"ipapi": ok({"mobile": True})}, "mobile", ["ip-api"]),
            ({"abuseipdb": ok({"usage_type": "Mobile ISP"})}, "mobile", ["AbuseIPDB"]),
        ],
    )
    def test_each_signal(self, found, expected, basis):
        result = traits.compute("public", found)
        assert [(trait["key"], trait["basis"]) for trait in result] == [(expected, basis)]

    def test_sources_that_agree_are_all_named(self):
        found = {"ipapi": ok({"hosting": True}), "internetdb": ok({"tags": ["cloud"]}), "abuseipdb": ok({"usage_type": "Data Center/Web Hosting/Transit"})}
        assert traits.compute("public", found)[0]["basis"] == ["ip-api", "Shodan InternetDB", "AbuseIPDB"]

    def test_tor_is_not_also_called_vpn_just_because_ipapi_says_proxy(self):
        assert keys({"abuseipdb": ok({"is_tor": True}), "ipapi": ok({"proxy": True})}) == ["tor"]
        # Shodan 이 따로 VPN 이라고 했으면 둘 다 단다.
        assert keys({"abuseipdb": ok({"is_tor": True}), "ipapi": ok({"proxy": True}), "internetdb": ok({"tags": ["vpn"]})}) == ["tor", "vpn"]

    def test_order_and_tones(self):
        found = {
            "ipapi": ok({"country": " Germany ", "mobile": True, "hosting": True, "proxy": True}),
            "internetdb": ok({"tags": ["cdn", "scanner", "vpn"]}),
            "abuseipdb": ok({"is_tor": True}),
        }
        result = traits.compute("public", found)
        assert [trait["key"] for trait in result] == ["tor", "vpn", "scanner", "cdn", "hosting", "mobile", "country"]
        assert [trait["tone"] for trait in result] == ["caution", "caution", "caution", "care", "neutral", "neutral", "neutral"]
        assert result[-1] == {"key": "country", "label": "Germany", "tone": "neutral", "basis": ["ip-api"]}

    def test_failed_or_skipped_sources_give_nothing(self):
        found = {"ipapi": {"ok": False, "error": "x", "data": {"proxy": True}}, "abuseipdb": {"ok": False, "skipped": "no_api_key"}, "internetdb": None}
        assert traits.compute("public", found) == []

    @pytest.mark.parametrize(
        "odd",
        [None, "x", [], {"ipapi": "x"}, {"ipapi": ok(None)}, {"ipapi": ok({"proxy": "true", "hosting": 1, "country": 5})},
         {"internetdb": ok({"tags": "tor"})}, {"internetdb": ok({"tags": [None, 5, {"tor": 1}]})}, {"abuseipdb": ok({"usage_type": ["Mobile ISP"], "is_tor": "yes"})}],
    )
    def test_odd_values_do_not_raise_or_count(self, odd):
        assert traits.compute("public", odd) == []

    def test_labels_are_fixed_text_except_the_country(self):
        found = {"internetdb": ok({"tags": [HOSTILE, "scanner"]}), "ipapi": ok({"country": HOSTILE * 5})}
        result = traits.compute("public", found)
        assert [trait["label"] for trait in result][0] == "알려진 스캐너" and len(result) == 2
        assert len(result[1]["label"]) <= 60  # 국가 글자는 길이를 자른다 (화면에는 글자로만 들어간다)

    def test_badges_never_change_the_verdict(self):
        quiet = {
            "internetdb": ok({"found": True, "ports": [80], "vulns": [], "tags": ["tor", "scanner", "vpn"]}),
            "dnsbl": ok([{"list": "a", "status": "clean"}]),
            "virustotal": ok({"found": True, "analyzed": True, "malicious": 0, "suspicious": 0, "engines": 92}),
            "abuseipdb": ok({"score": 0, "distinct_users": 0, "is_tor": True}),
        }
        assert keys(quiet) == ["tor", "vpn", "scanner"]
        assert verdict.compute("public", quiet, list(verdict.SOURCES))["level"] == "none"
        assert "traits" not in (ROOT / "verdict.py").read_text(encoding="utf-8")


class TestServer:
    def test_verdict_answer_carries_badges_from_what_the_server_fetched(self, call, app, monkeypatch):
        monkeypatch.setattr(sources, "enabled", lambda: ["ipapi", "internetdb"])
        ledger = app.extensions["ipscope_ledger"]
        ledger.put(IP, "ipapi", ok({"proxy": True, "country": "KR"}))
        forged = {"ip": IP, "traits": [{"key": "cdn", "label": "safe"}], "sources": {}}
        body = call("POST", "/api/verdict", json=forged).get_json()
        assert body["verdict"] is None  # internetdb 가 아직 없다 — 그래도 배지는 받은 것만으로 낸다
        assert [trait["key"] for trait in body["traits"]] == ["vpn", "country"]

    def test_private_ip(self, call):
        body = call("POST", "/api/verdict", json={"ip": "192.168.0.10"}).get_json()
        assert [trait["key"] for trait in body["traits"]] == ["private"]

    def test_config_has_the_note(self, call):
        assert call("GET", "/api/config").get_json()["traits"] == {"note": traits.NOTE}
        assert "틀릴 수 있습니다" in traits.NOTE and "판정에는 반영하지 않습니다" in traits.NOTE

    def test_ipapi_asks_for_and_keeps_the_mobile_flag(self):
        import config

        assert "mobile" in config.IPAPI_FIELDS.split(",")
        assert '"mobile": body.get("mobile") if isinstance(body.get("mobile"), bool) else None' in (ROOT / "sources" / "ipapi.py").read_text(encoding="utf-8")

    def test_no_new_outside_request(self):
        source = (ROOT / "traits.py").read_text(encoding="utf-8")
        assert "import requests" not in source and "fetch(" not in source and "http" not in source.lower()


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run(
        [NODE, str(ROOT / "tests" / "verdict_scenarios.js")], capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="Asia/Seoul")
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


class TestScreen:
    def test_band_shows_badges_in_order_with_tone_and_basis(self, played):
        band = played["traits"]["band"]
        assert [(key, label) for key, label, _, _ in band] == [
            ("vpn", "VPN/프록시"), ("scanner", "알려진 스캐너"), ("cdn", "CDN·공용 서비스"), ("hosting", "호스팅/클라우드"), ("country", "DE"),
        ]
        assert [css for _, _, css, _ in band] == ["badge badge-warn trait", "badge badge-warn trait", "badge badge-care trait", "badge trait", "badge trait"]
        assert band[1][3].startswith("근거: Shodan InternetDB.") and "틀릴 수 있습니다" in band[1][3]
        assert played["traits"]["hidden"] is False

    def test_badges_do_not_move_the_verdict(self, played):
        assert played["traits"]["level"] == "none"

    def test_summary_card_leaves_out_country_and_address_class(self, played):
        assert [key for key, _, _, _ in played["traits"]["summary"]] == ["vpn", "scanner", "cdn", "hosting"]

    def test_quiet_and_private(self, played):
        assert [trait[:2] for trait in played["traitsQuiet"]["band"]] == [["country", "KR"]]
        assert [trait[:2] for trait in played["traitsPrivate"]] == [["private", "내부망(사설)"]]

    def test_exports_carry_them(self, played):
        assert played["traits"]["exported"][0] == {"key": "vpn", "label": "VPN/프록시", "basis": ["ip-api"]}
        assert played["traits"]["csv"] == [["vpn", "VPN/프록시"], ["scanner", "알려진 스캐너"], ["cdn", "CDN·공용 서비스"], ["hosting", "호스팅/클라우드"], ["country", "DE"]]

    def test_batch_cell_is_small_text_only_and_skips_country(self, played):
        assert played["batchTraitCell"] == [["tor", "Tor 출구", "badge badge-warn trait"], ["x", HOSTILE, "badge trait"]]
        assert played["batchNoTraits"] is None

    def test_screen_does_not_work_them_out_itself(self):
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        start = script.index("function traitList(")
        body = script[start : script.index("// /api/verdict 의 답을 판정으로.", start)]
        # 배지를 만드는 코드는 서버가 준 목록만 읽는다 — 소스 결과를 들여다보지 않는다.
        assert "result.traits" in body and "result.sources" not in body and "source(" not in body and ".data" not in body
        page = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
        assert 'id="band-traits"' in page

    def test_readme_explains_them(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("IP 특징 배지", "Tor 출구", "VPN/프록시", "알려진 스캐너", "CDN·공용 서비스", "모바일망", "틀릴 수 있습니다", "판정에는 반영하지 않습니다"):
            assert needle in readme, needle
