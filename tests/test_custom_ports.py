"""포트 직접 입력 스캔: 입력 해석, API, 로그, 화면.

실제 접속은 이 PC의 127.0.0.1 에 잠깐 연 리스너에만 한다.
"""
import json
import shutil
import subprocess

import pytest

import audit
import config
from conftest import ROOT
from scanner.portscan import BadPorts, ScanManager, format_ports, parse_ports
from test_portscan import listeners, wait_finished  # noqa: F401

NODE = shutil.which("node")


class TestParse:
    @pytest.mark.parametrize(
        "text, expected",
        [
            ("3306", [3306]),
            ("443, 22 80", [22, 80, 443]),
            ("8000-8003,8002,22", [22, 8000, 8001, 8002, 8003]),
            (" 10 - 12 ,\n13\t", [10, 11, 12, 13]),
            ("1,65535", [1, 65535]),
            ("5-5", [5]),
        ],
    )
    def test_valid(self, text, expected):
        assert parse_ports(text) == expected

    def test_whole_range(self):
        assert parse_ports("1-65535") == list(range(1, 65536))

    @pytest.mark.parametrize(
        "text",
        ["", "  ", ",", None, 3306, [3306], "0", "65536", "0-10", "99999999", "100-50", "http", "-5", "5-", "1-2-3", "80;443", "８０", "+80", "1" + ",1" * 600],
    )
    def test_invalid(self, text):
        with pytest.raises(BadPorts):
            parse_ports(text)

    def test_format_is_compact_and_round_trips(self):
        ports = parse_ports("3306, 8000-8100, 22, 23")
        assert format_ports(ports) == "22-23,3306,8000-8100"
        assert parse_ports(format_ports(ports)) == ports


class TestManager:
    def test_finds_a_real_listener_outside_the_presets(self, listeners):  # noqa: F811
        port = listeners[0]
        assert port not in config.SCAN_PORTS_TOP100
        manager = ScanManager(allow_reserved=True, identify=None)
        result = wait_finished(manager.start("127.0.0.1", "custom", ports=str(port)))
        assert [entry["port"] for entry in result["ports"]] == [port]
        assert result["port_spec"] == str(port)

    def test_whole_range_finishes_and_probes_each_port_once(self):
        seen = []
        manager = ScanManager(probe=lambda ip, port, timeout: seen.append(port))
        result = wait_finished(manager.start("8.8.8.8", "custom", ports="1-65535"))
        assert result["status"] == "done" and sorted(seen) == list(range(1, 65536))

    def test_max_seconds(self):
        manager = ScanManager(connect_timeout=1.5, max_workers=100)
        assert manager.max_seconds(1) == 2 and manager.max_seconds(1000) == 15 and manager.max_seconds(65535) == 984


class TestApi:
    @pytest.fixture()
    def probed(self):
        return []

    @pytest.fixture()
    def scan_manager(self, probed):
        return ScanManager(probe=lambda ip, port, timeout: probed.append(port), on_finish=audit.scan_end)

    def test_scan_probes_only_the_given_ports(self, call, probed, scan_manager):
        response = call("POST", "/api/scan", json={"ip": "8.8.8.8", "scope": "custom", "ports": "33060, 3306-3307", "confirm": True})
        assert response.status_code == 202 and response.get_json()["total"] == 3
        result = wait_finished(scan_manager.get(response.get_json()["job_id"]))
        assert sorted(probed) == [3306, 3307, 33060]
        assert result["scope"] == "custom" and result["port_spec"] == "3306-3307,33060"

    @pytest.mark.parametrize("ports", [None, "", "abc", "0", "65536", 3306, ["3306"]])
    def test_bad_ports_are_400_and_nothing_is_sent(self, call, probed, ports):
        response = call("POST", "/api/scan", json={"ip": "8.8.8.8", "scope": "custom", "ports": ports, "confirm": True})
        assert response.status_code == 400 and "포트" in response.get_json()["error"] and probed == []

    def test_confirm_and_reserved_rules_still_apply(self, call, probed):
        for body in ({"ip": "8.8.8.8"}, {"ip": "127.0.0.1", "confirm": True}):
            assert call("POST", "/api/scan", json={"scope": "custom", "ports": "3306", **body}).status_code == 400
        assert probed == []

    def test_ports_are_ignored_for_preset_scopes(self, call):
        body = call("POST", "/api/scan", json={"ip": "8.8.8.8", "scope": "common", "ports": "1-65535", "confirm": True}).get_json()
        assert body["total"] == 30

    def test_classify_checks_ports_without_scanning(self, call, probed):
        good = call("POST", "/api/classify", json={"ip": "8.8.8.8", "ports": "3306, 8000-8100"}).get_json()
        assert good["ports"] == {"spec": "3306,8000-8100", "count": 102, "max_seconds": 3}
        bad = call("POST", "/api/classify", json={"ip": "8.8.8.8", "ports": "70000"})
        assert bad.status_code == 400 and "65535" in bad.get_json()["error"]
        assert "ports" not in call("POST", "/api/classify", json={"ip": "8.8.8.8"}).get_json()
        assert probed == []

    def test_config_announces_the_option(self, call):
        body = call("GET", "/api/config").get_json()
        assert body["custom_scan"]["name"] == "custom"
        assert "custom" not in [scope["name"] for scope in body["scan_scopes"] + body["bulk_scan"]["scopes"]]


def test_log_records_the_requested_ports(tmp_path):
    path = tmp_path / "scan.log"
    audit.configure(str(path))
    base = {"ip": "8.8.8.8", "ip_class": "public", "progress": {"total": 102}, "job_id": "j"}
    audit.scan_start({**base, "scope": "custom", "port_spec": "3306,8000-8100"})
    audit.scan_start({**base, "scope": "common", "port_spec": None})
    first, second = path.read_text(encoding="utf-8").splitlines()
    assert "scope=custom ports=102 port_spec=3306,8000-8100 job=j" in first
    assert "port_spec" not in second


class TestScreen:
    @pytest.fixture(scope="class")
    def played(self):
        if NODE is None:
            pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
        result = subprocess.run([NODE, str(ROOT / "tests" / "custom_ports_scenarios.js")], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def test_input_shows_only_for_custom_active_scan(self, played):
        assert played["options"] == ["Common (30개 포트)", "포트 직접 입력"]
        assert played["hiddenWhenPassive"] and played["hiddenForCommon"] and not played["hiddenForCustom"]

    def test_bad_ports_show_an_error_and_no_modal(self, played):
        assert played["bad"] == {"modal": False, "error": "포트는 1–65535 사이여야 함", "scans": 0}

    def test_modal_shows_ports_and_warns_when_slow(self, played):
        assert played["custom"] == {"open": True, "scope": "3306, 8000-8100 (102개 포트)", "slow": None}
        assert "약 17분" in played["full"]["slow"]

    def test_confirmed_ports_are_sent(self, played):
        assert played["scansBeforeConfirm"] == 0
        assert played["classifyBody"] == {"ip": "8.8.8.8", "ports": "3306, 8000-8100"}
        assert played["scanBodies"] == [{"ip": "8.8.8.8", "scope": "custom", "ports": "3306,8000-8100", "confirm": True}]
        assert "직접 입력 102개 포트 확인" in played["statusText"]
        assert 'port_spec,"3306,8000-8100"' in played["csv"]

    def test_preset_scope_does_not_send_leftover_ports(self, played):
        assert played["commonModal"]["scope"] == "Common (30개 포트)"
        assert played["commonClassify"] == {"ip": "8.8.8.8"}
        assert played["commonScan"] == {"ip": "8.8.8.8", "scope": "common", "confirm": True}
