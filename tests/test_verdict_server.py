"""종합 판정은 서버가 계산한다 (verdict.py, POST /api/verdict).

- 위험 기준: AbuseIPDB 75% 이상이면 그것만으로, 50% 이상이면 서로 다른 신고자가 5명 이상일 때만 위험.
- 서버는 자기가 직접 내놓은 소스 결과(장부)로만 계산한다. 화면이 보낸 수치는 받지 않는다.
- 기준값은 config.VERDICT_THRESHOLDS 한 곳에 있고 .env 의 IPSCOPE_VERDICT_* 로 바꾼다.
"""
import os
import subprocess
import sys

import pytest

import config
import sources
import verdict
from conftest import ROOT

ALL = ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"]
IP = "8.8.8.8"


def ok(data):
    return {"ok": True, "data": data}


def vt(malicious, suspicious=0):
    return ok({"found": True, "analyzed": True, "malicious": malicious, "suspicious": suspicious, "engines": 92})


def abuse(score, reporters=0):
    return ok({"score": score, "reports": reporters * 2, "distinct_users": reporters, "max_age_days": 90})


def quiet(**changed):
    base = {
        "internetdb": ok({"found": True, "ports": [80], "vulns": []}),
        "dnsbl": ok([{"list": "a.example", "status": "clean"}, {"list": "b.example", "status": "clean"}]),
        "virustotal": vt(0),
        "abuseipdb": abuse(0),
    }
    base.update(changed)
    return base


def level(found, **kwargs):
    return verdict.compute("public", found, ALL, **kwargs)["level"]


class TestAbuseDangerRule:
    @pytest.mark.parametrize(
        "score, reporters, expected",
        [
            (75, 0, "danger"),  # 아주 높으면 신고자 수와 관계없이
            (100, 1, "danger"),
            (74, 4, "warn"),  # 높지만 신고자가 적다
            (74, 5, "danger"),
            (50, 5, "danger"),  # 경계값
            (50, 4, "warn"),
            (49, 500, "warn"),  # 신고자가 많아도 점수가 기준 미만
            (25, 0, "warn"),
            (24, 100, "none"),
        ],
    )
    def test_score_and_reporters_decide_together(self, score, reporters, expected):
        assert level(quiet(abuseipdb=abuse(score, reporters))) == expected

    def test_unknown_reporter_count_never_raises_to_danger(self):
        for odd in (None, "9", True, float("nan"), float("inf"), [9]):
            data = {"score": 60, "distinct_users": odd}
            assert level(quiet(abuseipdb=ok(data))) == "warn", odd
        assert level(quiet(abuseipdb=ok({"score": 60}))) == "warn"

    def test_evidence_names_the_reporter_count_in_the_band_it_matters(self):
        def evidence(score, reporters):
            return verdict.compute("public", quiet(abuseipdb=abuse(score, reporters)), ALL)["evidence"][1]

        assert evidence(60, 7) == "AbuseIPDB 60% (신고자 7명)"
        assert evidence(60, 2) == "AbuseIPDB 60% (신고자 2명)"
        assert evidence(80, 7) == "AbuseIPDB 80%" and evidence(30, 7) == "AbuseIPDB 30%"

    def test_signal_strength_per_metric(self):
        found = quiet(abuseipdb=abuse(60, 9), virustotal=vt(2), dnsbl=ok([{"list": "a", "status": "listed"}]))
        result = verdict.compute("public", found, ALL)
        assert result["signals"] == {"virustotal": "warn", "abuseipdb": "danger", "dnsbl": "warn", "cves": None}
        assert result["level"] == "danger" and result["rank"] == 3 and result["label"] == "위험"

    def test_other_rules_are_unchanged(self):
        assert level(quiet(virustotal=vt(5))) == "danger" and level(quiet(virustotal=vt(4, 3))) == "warn"
        assert level(quiet()) == "none"
        assert level(quiet(internetdb=ok({"found": True, "vulns": ["CVE-2024-0001"]}))) == "warn"

    def test_custom_thresholds_are_used_and_reported(self):
        custom = dict(config.VERDICT_THRESHOLDS, abuse_danger_with_reporters=40, abuse_reporters_min=2)
        result = verdict.compute("public", quiet(abuseipdb=abuse(45, 2)), ALL, thresholds=custom)
        assert result["level"] == "danger" and result["thresholds"] == custom
        assert level(quiet(abuseipdb=abuse(45, 2))) == "warn"  # 기본 기준으로는 주의


class TestWhenThereIsNoVerdictYet:
    def test_none_while_an_enabled_source_has_not_answered(self):
        assert verdict.compute("public", {"virustotal": vt(9)}, ALL) is None
        assert verdict.compute("public", {}, ALL) is None

    def test_sources_that_are_off_are_not_waited_for(self):
        found = {"internetdb": quiet()["internetdb"], "dnsbl": quiet()["dnsbl"]}
        result = verdict.compute("public", found, ["internetdb", "dnsbl", "rdap"])
        assert result["level"] == "none" and result["missing"] == ["VirusTotal(키 없음)", "AbuseIPDB(키 없음)"]

    def test_stored_snapshots_always_get_a_verdict(self):
        result = verdict.compute("public", {"rdap": ok({})}, ALL, stored=True)
        assert result["level"] == "unknown" and "AbuseIPDB(기록 없음)" in result["missing"]

    def test_private_and_reserved_are_unknown_without_looking_at_anything(self):
        result = verdict.compute("private", quiet(virustotal=vt(50)), ALL)
        assert (result["level"], result["reason"], result["evidence"]) == ("unknown", "사설 IP라 외부 조회를 하지 않음", [])
        assert verdict.compute("reserved", {}, ALL)["level"] == "unknown"

    @pytest.mark.parametrize("odd", [None, "x", 3, [], {"virustotal": "x", "abuseipdb": None, "dnsbl": 3, "internetdb": []}])
    def test_odd_input_does_not_raise(self, odd):
        assert verdict.compute("public", odd, [], stored=True)["level"] == "unknown"


class TestLedger:
    def test_keeps_the_latest_result_per_source(self):
        ledger = verdict.Ledger()
        ledger.put(IP, "virustotal", vt(0))
        ledger.put(IP, "virustotal", vt(9))
        ledger.put(IP, "abuseipdb", abuse(0))
        assert ledger.get(IP) == {"virustotal": vt(9), "abuseipdb": abuse(0)} and ledger.get("1.1.1.1") == {}

    def test_forgets_the_oldest_ip_past_the_limit(self):
        ledger = verdict.Ledger(max_ips=2)
        for ip in ("1.1.1.1", "2.2.2.2"):
            ledger.put(ip, "virustotal", vt(0))
        ledger.put("1.1.1.1", "abuseipdb", abuse(0))  # 다시 쓰인 IP 는 새것으로 친다
        ledger.put("3.3.3.3", "virustotal", vt(0))
        assert ledger.get("2.2.2.2") == {} and set(ledger.get("1.1.1.1")) == {"virustotal", "abuseipdb"}

    def test_returned_copy_does_not_change_the_ledger(self):
        ledger = verdict.Ledger()
        ledger.put(IP, "virustotal", vt(0))
        ledger.get(IP)["abuseipdb"] = abuse(100)
        assert set(ledger.get(IP)) == {"virustotal"}


class TestEndpoint:
    @pytest.fixture()
    def everything_on(self, monkeypatch):
        monkeypatch.setattr(sources, "enabled", lambda: list(ALL))

    @pytest.fixture()
    def ledger(self, app):
        return app.extensions["ipscope_ledger"]

    def fill(self, ledger, found, ip=IP):
        for name, result in found.items():
            ledger.put(ip, name, result)

    def test_verdict_comes_from_what_the_server_fetched(self, call, ledger, everything_on):
        self.fill(ledger, quiet(abuseipdb=abuse(60, 7)))
        body = call("POST", "/api/verdict", json={"ip": IP}).get_json()
        assert body["ok"] is True and body["ip"] == IP and body["ip_class"] == "public"
        assert body["verdict"]["level"] == "danger" and "AbuseIPDB 60% (신고자 7명)" in body["verdict"]["evidence"]
        assert body["verdict"]["thresholds"] == config.VERDICT_THRESHOLDS

    def test_numbers_sent_by_the_screen_are_ignored(self, call, ledger, everything_on):
        self.fill(ledger, quiet(virustotal=vt(40)))
        forged = {"ip": IP, "sources": quiet(), "verdict": {"level": "none"}, "level": "none", "thresholds": {"vt_malicious_danger": 999}}
        assert call("POST", "/api/verdict", json=forged).get_json()["verdict"]["level"] == "danger"

    def test_no_verdict_until_every_enabled_source_was_fetched_here(self, call, ledger, everything_on):
        assert call("POST", "/api/verdict", json={"ip": IP}).get_json()["verdict"] is None
        self.fill(ledger, {"virustotal": vt(40)})
        assert call("POST", "/api/verdict", json={"ip": IP}).get_json()["verdict"] is None

    def test_another_ip_does_not_borrow_results(self, call, ledger, everything_on):
        self.fill(ledger, quiet(virustotal=vt(40)))
        assert call("POST", "/api/verdict", json={"ip": "1.1.1.1"}).get_json()["verdict"] is None

    def test_private_ip_is_unknown(self, call):
        body = call("POST", "/api/verdict", json={"ip": "192.168.0.10"}).get_json()
        assert body["ip_class"] == "private" and body["verdict"]["level"] == "unknown"

    @pytest.mark.parametrize("bad", ["example.com", "8.8.8.8/24", "", None, 5, ["8.8.8.8"]])
    def test_bad_input_is_rejected(self, call, bad):
        assert call("POST", "/api/verdict", json={"ip": bad}).status_code == 400

    def test_needs_the_session_token(self, call):
        assert call("POST", "/api/verdict", json={"ip": IP}, token=None).status_code == 403
        assert call("POST", "/api/verdict", json={"ip": IP}, origin="https://evil.example").status_code == 403

    def test_asking_makes_no_outside_request(self, call, http, ledger, everything_on):
        self.fill(ledger, quiet())
        call("POST", "/api/verdict", json={"ip": IP})
        assert http.calls == []

    def test_source_answers_reach_the_ledger(self, call, monkeypatch, ledger):
        answers = quiet(abuseipdb=abuse(90))
        monkeypatch.setattr(sources, "enabled", lambda: list(verdict.SOURCES))
        monkeypatch.setattr(sources, "run", lambda name, ip, cache=None, refresh=False: dict(answers[name], ip=ip, ip_class="public", source=name))
        for name in verdict.SOURCES:
            assert call("POST", f"/api/source/{name}", json={"ip": IP}).status_code == 200
        assert set(ledger.get(IP)) == set(verdict.SOURCES)
        assert call("POST", "/api/verdict", json={"ip": IP}).get_json()["verdict"]["level"] == "danger"

    def test_config_carries_the_thresholds_the_screen_shows(self, call):
        shown = call("GET", "/api/config").get_json()["verdict"]
        assert shown["thresholds"] == config.VERDICT_THRESHOLDS and shown["note"] == verdict.NOTE
        assert shown["sources"] == list(verdict.SOURCES) and set(shown["levels"]) == {"danger", "warn", "none", "unknown"}


class TestThresholdSettings:
    def test_defaults(self):
        assert config.VERDICT_THRESHOLDS == {
            "vt_malicious_danger": 5, "abuse_danger": 75, "abuse_danger_with_reporters": 50, "abuse_reporters_min": 5,
            "vt_flagged_warn": 1, "abuse_warn": 25, "dnsbl_listed_warn": 1, "cve_warn": 1,
        }

    def test_blank_means_default_and_numbers_are_taken(self):
        assert config.parse_threshold("abuse_danger", None) == 75 and config.parse_threshold("abuse_danger", "  ") == 75
        assert config.parse_threshold("abuse_danger", " 60 ") == 60 and config.parse_threshold("abuse_reporters_min", "10") == 10

    @pytest.mark.parametrize("bad", ["0", "101", "-5", "5.5", "high", "７５", "1e2"])
    def test_out_of_range_or_not_a_number_is_refused(self, bad):
        with pytest.raises(ValueError) as error:
            config.parse_threshold("abuse_danger", bad)
        assert "IPSCOPE_VERDICT_ABUSE_DANGER" in str(error.value)

    def run_config(self, **env):
        clean = {key: value for key, value in os.environ.items() if not key.startswith("IPSCOPE_")}
        return subprocess.run(
            [sys.executable, "-c", "import config, json; print(json.dumps(config.VERDICT_THRESHOLDS))"],
            cwd=str(ROOT), env=dict(clean, **env), capture_output=True, text=True, timeout=30,
        )

    def test_env_changes_a_threshold(self):
        done = self.run_config(IPSCOPE_VERDICT_ABUSE_DANGER_WITH_REPORTERS="40", IPSCOPE_VERDICT_ABUSE_REPORTERS_MIN="3")
        assert done.returncode == 0 and '"abuse_danger_with_reporters": 40' in done.stdout and '"abuse_reporters_min": 3' in done.stdout

    def test_app_refuses_to_start_on_a_bad_threshold(self):
        done = self.run_config(IPSCOPE_VERDICT_ABUSE_DANGER="abc")
        assert done.returncode != 0 and "IPSCOPE_VERDICT_ABUSE_DANGER" in done.stderr and "Traceback" not in done.stderr

    def test_example_env_and_readme_name_the_settings(self):
        example = (ROOT / ".env.example").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for name in config.VERDICT_THRESHOLDS:
            assert f"IPSCOPE_VERDICT_{name.upper()}" in example, name
        assert "IPSCOPE_VERDICT_" in readme and "신고자" in readme
