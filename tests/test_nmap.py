"""nmap 연동 (스펙 10장 4단계): -sV, 전체 포트. 설치돼 있을 때만 노출.

nmap 을 실제로 실행하지 않는다. 가짜 프로세스(모의 실행)로 검증한다.
"""
import threading
import time

import pytest

import audit
import config
from conftest import BASE_URL, ROOT, TEST_PORT, TEST_TOKEN, WAIT, wait_until
from scanner import nmapscan, portscan

XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -p- -n -oX - 8.8.4.4" version="7.95">
<taskprogress task="Connect Scan" time="1" percent="25.00" remaining="30" etc="2"/>
<taskprogress task="Connect Scan" time="2" percent="50.00" remaining="20" etc="2"/>
<taskprogress task="Service scan" time="3" percent="40.00" remaining="10" etc="2"/>
<host starttime="1" endtime="2"><status state="up" reason="syn-ack"/>
<address addr="8.8.4.4" addrtype="ipv4"/>
<ports><extraports state="closed" count="65531"/>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="8080"><state state="filtered" reason="no-response"/><service name="http-proxy" method="table" conf="3"/></port>
<port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port>
<port protocol="tcp" portid="31337"><state state="open" reason="syn-ack"/></port>
<port protocol="tcp" portid="9000"><state state="open"/><service name="unknown" product="&lt;script&gt;alert(1)&lt;/script&gt;&#x9;" version="x"/></port>
</ports></host>
<runstats><finished time="2" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""

DOWN_XML = """<?xml version="1.0"?><nmaprun><runstats><finished exit="success"/><hosts up="0" down="1" total="1"/></runstats></nmaprun>"""


class FakeProcess:
    """subprocess.Popen 흉내. gate 가 있으면 열릴 때까지(또는 terminate 될 때까지) 출력이 멈춘다."""

    def __init__(self, output=XML, code=0, gate=None):
        self._lines = output.splitlines(keepends=True)
        self._code = code
        self._gate = gate
        self.terminated = threading.Event()
        self.stdout = self._read()

    def _read(self):
        for index, line in enumerate(self._lines):
            if self._gate is not None and index == 4:
                while not self._gate.is_set() and not self.terminated.is_set():
                    time.sleep(0.01)
            if self.terminated.is_set():
                return
            yield line

    def wait(self):
        return -15 if self.terminated.is_set() else self._code

    def terminate(self):
        self.terminated.set()


class FakePopen:
    def __init__(self, **process_args):
        self.process_args = process_args
        self.calls = []
        self.processes = []

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        process = FakeProcess(**self.process_args)
        self.processes.append(process)
        return process


def manager_with(popen, **kwargs):
    def run(path, ip, cancel_event, on_progress):
        return nmapscan.run(path, ip, cancel_event, on_progress, popen=popen, timeout=kwargs.pop("timeout", 30))

    return portscan.ScanManager(
        probe=lambda ip, port, timeout: pytest.fail("nmap 작업이 connect 스캔을 하면 안 됨"),
        nmap_path="/opt/fake/nmap",
        nmap_run=run,
        on_finish=audit.scan_end,
    )


# ── 명령 구성·XML 파싱 ───────────────────────────────────────────────
class TestCommand:
    def test_uses_sv_and_all_ports(self):
        args = nmapscan.command("/usr/local/bin/nmap", "8.8.4.4")
        assert args[0] == "/usr/local/bin/nmap" and args[-1] == "8.8.4.4"
        assert "-sV" in args and "-p-" in args
        assert args[args.index("-oX") + 1] == "-"
        assert "-6" not in args

    def test_ipv6_adds_dash_six(self):
        assert nmapscan.command("nmap", "2001:db8::1")[-2:] == ["-6", "2001:db8::1"]

    def test_runs_without_shell_and_with_argument_list(self):
        popen = FakePopen()
        nmapscan.run("/opt/fake/nmap", "8.8.4.4", threading.Event(), popen=popen, timeout=5)
        ((args, kwargs),) = popen.calls
        assert isinstance(args, list) and args == nmapscan.command("/opt/fake/nmap", "8.8.4.4")
        assert not kwargs.get("shell")

    def test_find_uses_configured_binary_name(self, monkeypatch):
        seen = []
        monkeypatch.setattr(nmapscan.shutil, "which", lambda name: seen.append(name) or None)
        assert nmapscan.find() is None and seen == [config.NMAP_BINARY]


class TestParseXml:
    def test_open_tcp_ports_in_spec_format(self):
        entries = nmapscan.parse_xml(XML)
        assert [entry["port"] for entry in entries] == [22, 443, 9000, 31337]  # 열린 TCP 만, 번호순
        ssh, https, hostile, bare = entries
        assert ssh == {
            "port": 22, "service": "ssh", "latency_ms": None,
            "banner": "OpenSSH 9.6p1 (Ubuntu Linux; protocol 2.0)", "tls": None, "ssh": None,
        }
        assert (https["service"], https["banner"]) == ("https", "nginx 1.24.0")
        assert (bare["service"], bare["banner"]) == (None, None)

    def test_hostile_strings_stay_text_and_lose_control_chars(self):
        hostile = nmapscan.parse_xml(XML)[2]
        assert hostile["banner"] == "<script>alert(1)</script> x"  # 화면에는 textContent 로만 들어간다
        assert "\t" not in hostile["banner"]

    def test_long_values_are_truncated(self):
        xml = XML.replace('product="OpenSSH"', 'product="' + "A" * 5000 + '"')
        assert len(nmapscan.parse_xml(xml)[0]["banner"]) < 400

    def test_host_down_is_a_clear_error(self):
        with pytest.raises(nmapscan.NmapError, match="호스트 탐지"):
            nmapscan.parse_xml(DOWN_XML)

    @pytest.mark.parametrize("text", ["", "not xml", XML[:400], '<!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>'])
    def test_broken_or_suspicious_output_is_rejected(self, text):
        with pytest.raises(nmapscan.NmapError, match="읽을 수 없음"):
            nmapscan.parse_xml(text)

    def test_no_open_ports(self):
        xml = XML.replace('state="open"', 'state="closed"')
        assert nmapscan.parse_xml(xml) == []


class TestRun:
    def test_reports_progress_and_returns_ports(self):
        progress = []
        entries = nmapscan.run(
            "nmap", "8.8.4.4", threading.Event(), lambda task, pct: progress.append((task, pct)), popen=FakePopen(), timeout=5
        )
        assert progress == [("Connect Scan", 25.0), ("Connect Scan", 50.0), ("Service scan", 40.0)]
        assert len(entries) == 4

    def test_nonzero_exit_is_error(self):
        with pytest.raises(nmapscan.NmapError, match="종료 코드 1"):
            nmapscan.run("nmap", "8.8.4.4", threading.Event(), popen=FakePopen(code=1), timeout=5)

    def test_missing_binary_is_error(self):
        def popen(args, **kwargs):
            raise FileNotFoundError("nmap")

        with pytest.raises(nmapscan.NmapError, match="실행할 수 없음"):
            nmapscan.run("/nope/nmap", "8.8.4.4", threading.Event(), popen=popen, timeout=5)

    def test_cancel_terminates_the_process(self):
        popen, cancel = FakePopen(gate=threading.Event()), threading.Event()
        threading.Timer(0.2, cancel.set).start()
        with pytest.raises(nmapscan.NmapCancelled):
            nmapscan.run("nmap", "8.8.4.4", cancel, popen=popen, timeout=30)
        assert popen.processes[0].terminated.is_set()

    def test_timeout_terminates_the_process(self):
        popen = FakePopen(gate=threading.Event())
        with pytest.raises(nmapscan.NmapError, match="시간 초과"):
            nmapscan.run("nmap", "8.8.4.4", threading.Event(), popen=popen, timeout=0.3)
        assert popen.processes[0].terminated.is_set()

    def test_oversized_output_is_stopped(self, monkeypatch):
        monkeypatch.setattr(nmapscan, "_MAX_OUTPUT_BYTES", 200)
        popen = FakePopen()
        with pytest.raises(nmapscan.NmapError, match="너무 큼"):
            nmapscan.run("nmap", "8.8.4.4", threading.Event(), popen=popen, timeout=5)
        assert popen.processes[0].terminated.is_set()


# ── ScanManager: 기존 능동 스캔과 같은 규칙 ──────────────────────────
class TestManager:
    def test_scope_exists_only_when_nmap_was_found(self):
        assert config.NMAP_SCOPE not in portscan.ScanManager().scopes
        manager = portscan.ScanManager(nmap_path="/opt/fake/nmap")
        assert len(manager.scopes[config.NMAP_SCOPE]) == 65535
        assert list(manager.scopes)[:2] == ["common", "top100"]  # 기존 범위는 그대로

    def test_without_nmap_the_scope_is_unknown(self):
        with pytest.raises(portscan.UnknownScope):
            portscan.ScanManager(probe=lambda *a: None).start("8.8.4.4", config.NMAP_SCOPE)

    def test_runs_nmap_and_fills_ports(self):
        popen = FakePopen()
        job = manager_with(popen).start("8.8.4.4", config.NMAP_SCOPE)
        job.thread.join(timeout=WAIT)
        snapshot = job.snapshot()
        assert (snapshot["status"], snapshot["engine"], snapshot["origin"]) == ("done", "nmap", "active")
        assert snapshot["progress"] == {"done": 65535, "total": 65535}
        assert [entry["port"] for entry in snapshot["ports"]] == [22, 443, 9000, 31337]
        assert snapshot["ports"][0]["banner"].startswith("OpenSSH 9.6p1")
        assert snapshot["cached"] is False
        assert popen.calls[0][0][-1] == "8.8.4.4"

    def test_connect_scopes_still_use_connect_scan(self):
        probed = []
        manager = portscan.ScanManager(
            probe=lambda ip, port, timeout: probed.append(port), nmap_path="/opt/fake/nmap",
            nmap_run=lambda *a: pytest.fail("connect 범위에서 nmap 을 실행하면 안 됨"),
        )
        job = manager.start("8.8.4.4", "common")
        job.thread.join(timeout=WAIT)
        assert job.snapshot()["engine"] == "connect" and len(probed) == 30

    @pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1"])
    def test_reserved_targets_are_refused_before_nmap_runs(self, ip):
        popen = FakePopen()
        with pytest.raises(portscan.ScanRefused):
            manager_with(popen).start(ip, config.NMAP_SCOPE)
        assert popen.calls == []

    @pytest.mark.parametrize("value", ["example.com", "8.8.4.4 --script=x", "-iL /etc/passwd", "203.0.113.0/24", "", None, 5])
    def test_only_a_validated_ip_reaches_the_command_line(self, value):
        popen = FakePopen()
        with pytest.raises((ValueError, TypeError)):
            manager_with(popen).start(value, config.NMAP_SCOPE)
        assert popen.calls == []

    def test_only_one_scan_at_a_time_across_engines(self):
        gate = threading.Event()
        manager = manager_with(FakePopen(gate=gate))
        job = manager.start("8.8.4.4", config.NMAP_SCOPE)
        with pytest.raises(portscan.ScanBusy):
            manager.start("8.8.8.8", "common")
        with pytest.raises(portscan.ScanBusy):
            manager.start("8.8.8.8", config.NMAP_SCOPE)
        gate.set()
        job.thread.join(timeout=WAIT)

    def test_progress_is_visible_while_running_and_cancel_works(self):
        popen = FakePopen(gate=threading.Event())
        manager = manager_with(popen)
        job = manager.start("8.8.4.4", config.NMAP_SCOPE)
        # 가짜 nmap 은 "Connect Scan 25%" 까지 내놓고 멈춰 있다.
        assert wait_until(lambda: job.snapshot()["progress"]["done"] == 65535 // 4)
        running = job.snapshot()
        assert running["status"] == "running" and running["ports"] == []

        manager.cancel(job.id)
        job.thread.join(timeout=WAIT)
        snapshot = job.snapshot()
        assert snapshot["status"] == "cancelled" and snapshot["ports"] == []
        assert popen.processes[0].terminated.is_set()

    def test_progress_never_reaches_total_before_nmap_finishes(self):
        release, reported = threading.Event(), threading.Event()

        def run(path, ip, cancel_event, on_progress):
            for task, percent in [("Ping Scan", 100.0), ("Connect Scan", 100.0), ("Service scan", 10.0), ("NSE", 99.0)]:
                on_progress(task, percent)
            reported.set()
            release.wait(WAIT)
            return []

        manager = portscan.ScanManager(probe=lambda *a: None, nmap_path="/opt/fake/nmap", nmap_run=run)
        job = manager.start("8.8.4.4", config.NMAP_SCOPE)
        assert reported.wait(WAIT)
        assert job.snapshot()["progress"] == {"done": 65534, "total": 65535}
        release.set()
        job.thread.join(timeout=WAIT)
        assert job.snapshot()["progress"] == {"done": 65535, "total": 65535}

    def test_nmap_failure_becomes_job_error_with_safe_message(self):
        job = manager_with(FakePopen(code=2)).start("8.8.4.4", config.NMAP_SCOPE)
        job.thread.join(timeout=WAIT)
        snapshot = job.snapshot()
        assert (snapshot["status"], snapshot["ok"], snapshot["error"]) == ("error", False, "nmap 실행 실패 (종료 코드 2)")

    def test_unexpected_crash_does_not_leak_details(self):
        def boom(*args):
            raise RuntimeError("/secret/path detail")

        manager = portscan.ScanManager(probe=lambda *a: None, nmap_path="/opt/fake/nmap", nmap_run=boom)
        job = manager.start("8.8.4.4", config.NMAP_SCOPE)
        job.thread.join(timeout=WAIT)
        assert job.snapshot()["error"] == "스캔 중 내부 오류"


# ── API ──────────────────────────────────────────────────────────────
@pytest.fixture()
def nmap_client(log_file):
    from app import create_app

    popen = FakePopen()
    application = create_app(
        port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), scan_manager=manager_with(popen), use_cache=False
    )
    client = application.test_client()

    def request(method, path, token=TEST_TOKEN, **kwargs):
        headers = {config.TOKEN_HEADER: token} if token else {}
        return client.open(path, method=method, base_url=BASE_URL, headers=headers, **kwargs)

    request.popen = popen
    return request


class TestApi:
    def test_scope_is_listed_when_nmap_is_available(self, nmap_client):
        scopes = nmap_client("GET", "/api/config").get_json()["scan_scopes"]
        assert scopes[-1] == {"name": "nmap_all", "label": "nmap 전체 포트 (-sV)", "ports": 65535}
        assert [scope["name"] for scope in scopes] == ["common", "top100", "nmap_all"]

    def test_scope_is_hidden_and_refused_when_nmap_is_missing(self, call, http):
        """conftest 의 기본 앱: nmap 없음."""
        names = [scope["name"] for scope in call("GET", "/api/config").get_json()["scan_scopes"]]
        assert names == ["common", "top100"]
        response = call("POST", "/api/scan", json={"ip": "8.8.4.4", "scope": "nmap_all", "confirm": True})
        assert response.status_code == 400 and "알 수 없는 스캔 범위" in response.get_json()["error"]

    def test_default_app_detects_nmap_at_startup(self, monkeypatch, log_file):
        from app import create_app

        monkeypatch.setattr(nmapscan, "find", lambda: None)
        missing = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), use_cache=False)
        assert "nmap_all" not in missing.extensions["ipscope_scans"].scopes
        monkeypatch.setattr(nmapscan, "find", lambda: "/opt/fake/nmap")
        found = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file), use_cache=False)
        assert "nmap_all" in found.extensions["ipscope_scans"].scopes

    @pytest.mark.parametrize("confirm", [None, False, "true", 1])
    def test_confirm_is_required(self, nmap_client, confirm):
        body = {"ip": "8.8.4.4", "scope": "nmap_all"}
        if confirm is not None:
            body["confirm"] = confirm
        assert nmap_client("POST", "/api/scan", json=body).status_code == 400
        assert nmap_client.popen.calls == []

    def test_security_checks_apply(self, nmap_client):
        body = {"ip": "8.8.4.4", "scope": "nmap_all", "confirm": True}
        assert nmap_client("POST", "/api/scan", json=body, token=None).status_code == 403
        assert nmap_client("POST", "/api/scan", data="x", content_type="text/plain").status_code == 415
        assert nmap_client.popen.calls == []

    def test_reserved_is_refused_and_private_gets_internal_warning(self, nmap_client):
        refused = nmap_client("POST", "/api/scan", json={"ip": "127.0.0.1", "scope": "nmap_all", "confirm": True})
        assert refused.status_code == 400 and nmap_client.popen.calls == []
        started = nmap_client("POST", "/api/scan", json={"ip": "192.168.0.10", "scope": "nmap_all", "confirm": True})
        assert started.status_code == 202
        assert started.get_json()["warning"] == "internal_target"

    def test_full_flow_and_audit_log(self, nmap_client, log_file):
        started = nmap_client("POST", "/api/scan", json={"ip": "8.8.4.4", "scope": "nmap_all", "confirm": True})
        assert started.status_code == 202
        body = started.get_json()
        assert (body["scope"], body["total"], body["ip_class"]) == ("nmap_all", 65535, "public")

        def finished():
            return nmap_client("GET", f"/api/scan/{body['job_id']}").get_json()["status"] != "running"

        assert wait_until(finished)
        snapshot = nmap_client("GET", f"/api/scan/{body['job_id']}").get_json()
        assert snapshot["status"] == "done" and snapshot["engine"] == "nmap"
        assert [entry["port"] for entry in snapshot["ports"]] == [22, 443, 9000, 31337]
        assert wait_until(lambda: log_file.exists() and "scan_end" in log_file.read_text(encoding="utf-8"))
        lines = log_file.read_text(encoding="utf-8").splitlines()
        assert "scan_start ip=8.8.4.4 class=public scope=nmap_all ports=65535" in lines[0]
        assert "active_scan=yes" in lines[0] and "open=4" in lines[-1]


class TestUi:
    def test_modal_has_nmap_notice_hidden_by_default(self, call):
        page = call("GET", "/").get_data(as_text=True)
        assert 'id="modal-nmap" class="notice" hidden' in page

    def test_scope_options_come_only_from_server_config(self, call):
        page = call("GET", "/").get_data(as_text=True)
        assert '<select id="scan-scope" class="select" hidden></select>' in page  # 고정 옵션 없음
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        assert "body.scan_scopes" in script and '"nmap_all"' in script

    def test_readme_explains_nmap(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "nmap" in readme and "설치돼 있을 때만" in readme
