"""대량 포트 스캔 (Go 엔진: goscan/ → bin/ipscope-scan, scanner/bulkscan.py, static/bulk.js).

능동 스캔이므로 단일 스캔과 같은 규칙을 지키는지 본다: 확인 없이는 시작하지 않고, 예약 대역은 거부하고,
한 번에 한 작업만 돌리고, 시작·끝을 기록에 남긴다. 엔진이 내놓은 값도 그대로 믿지 않는다.
실제 접속은 이 컴퓨터 안(127.0.0.1)의 임시 리스너에만 한다. 엔진이 빌드돼 있지 않으면 그 테스트는 건너뛴다.
"""
import io
import json
import os
import shutil
import socket
import subprocess
import threading
import time

import pytest

import audit
import config
from conftest import ROOT, wait_until
from scanner import bulkscan

NODE = shutil.which("node")
ENGINE = bulkscan.find_engine()
GO = shutil.which("go") or next(
    (path for path in (os.path.expanduser("~/.local/go/bin/go"), "/usr/local/go/bin/go") if os.path.exists(path)), None
)
HOSTILE = '<img src=x onerror="alert(1)">'
needs_engine = pytest.mark.skipif(ENGINE is None, reason="bin/ipscope-scan 이 빌드돼 있지 않음 (Go 필요)")


class FakeProcess:
    """엔진 흉내: 정해 둔 줄을 표준 출력으로 내놓는다. hold 를 주면 풀어 줄 때까지 끝나지 않는다."""

    def __init__(self, lines, code=0, stderr=b"", hold=None):
        self.stdin = io.BytesIO()
        self.stdin.close = lambda: None  # 닫은 뒤에도 받은 글을 읽을 수 있게
        self._lines = [json.dumps(line).encode() + b"\n" if not isinstance(line, bytes) else line for line in lines]
        self.stderr = io.BytesIO(stderr)
        self._code = code
        self._hold = hold
        self.terminated = False
        self.stdout = self

    def readline(self, _limit=-1):
        if self._lines:
            return self._lines.pop(0)
        if self._hold is not None:
            self._hold.wait(20)
        return b""

    def close(self):
        pass

    def poll(self):
        return None if (self._hold is not None and not self._hold.is_set()) else self._code

    def wait(self, timeout=None):
        return self._code

    def terminate(self):
        self.terminated = True
        if self._hold is not None:
            self._hold.set()

    kill = terminate


def manager_with(lines, **kwargs):
    seen = {}
    process_options = {key: kwargs.pop(key) for key in ("code", "stderr", "hold") if key in kwargs}

    def launch(args):
        seen["args"] = args
        seen["process"] = FakeProcess(lines, **process_options)
        return seen["process"]

    manager = bulkscan.BulkManager(engine="/fake/ipscope-scan", launch=launch, scopes={"t": [22, 80, 443]}, **kwargs)
    return manager, seen


def finished(job):
    job.thread.join(20)
    assert not job.thread.is_alive()
    return job.snapshot()


def host(ip, *ports):
    return {"type": "host", "ip": ip, "open": [{"port": port, "ms": 1.26} for port in ports], "closed": 0, "no_reply": 3 - len(ports)}


DONE = {"type": "done", "cancelled": False, "elapsed_ms": 5}


class TestTargets:
    def test_valid_list_is_cleaned_and_classified(self):
        targets = bulkscan.check_targets([" 8.8.8.8 ", "10.0.0.5", "8.8.8.8", "2001:4860:4860::8888"], 10)
        assert targets == [("8.8.8.8", "public"), ("10.0.0.5", "private"), ("2001:4860:4860::8888", "public")]

    def test_ipv4_written_as_ipv6_is_scanned_under_its_ipv4_name(self):
        # 엔진은 ::ffff:a.b.c.d 를 a.b.c.d 로 바꿔 답한다. 같은 이름으로 맞춰 두지 않으면 결과가 버려진다.
        targets = bulkscan.check_targets(["::ffff:8.8.8.8", "8.8.8.8", "::FFFF:0A00:0005", "::ffff:1.1.1.1"], 10)
        assert targets == [("8.8.8.8", "public"), ("10.0.0.5", "private"), ("1.1.1.1", "public")]
        with pytest.raises(bulkscan.BulkRejected) as refused:
            bulkscan.check_targets(["::ffff:127.0.0.1"], 10)
        assert refused.value.reason == "reserved" and refused.value.items == ["127.0.0.1"]

    def test_results_for_ipv4_written_as_ipv6_are_kept(self):
        manager, seen = manager_with([host("8.8.8.8", 22), DONE])
        snapshot = finished(manager.start(["::ffff:8.8.8.8"], "t"))
        assert seen["process"].stdin.getvalue() == b"8.8.8.8\n"
        assert snapshot["status"] == "done" and snapshot["hosts_done"] == 1 and snapshot["hosts"][0]["ip"] == "8.8.8.8"

    @pytest.mark.parametrize("bad", ["example.com", "8.8.8.8/24", "8.8.8.8:80", "http://8.8.8.8", "", None, 5, ["8.8.8.8"], HOSTILE])
    def test_one_bad_entry_rejects_the_whole_list(self, bad):
        with pytest.raises(bulkscan.BulkRejected) as refused:
            bulkscan.check_targets(["8.8.8.8", bad], 10)
        assert refused.value.reason == "invalid" and refused.value.count == 1

    @pytest.mark.parametrize("reserved", ["127.0.0.1", "::1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.1"])
    def test_reserved_ranges_are_refused(self, reserved):
        with pytest.raises(bulkscan.BulkRejected) as refused:
            bulkscan.check_targets(["8.8.8.8", reserved], 10)
        assert refused.value.reason == "reserved" and refused.value.items == [reserved]

    @pytest.mark.parametrize("empty", [[], None, "8.8.8.8", {"ips": []}, 5])
    def test_needs_a_non_empty_list(self, empty):
        with pytest.raises(bulkscan.BulkRejected) as refused:
            bulkscan.check_targets(empty, 10)
        assert refused.value.reason == "empty"

    def test_count_limit_applies_after_duplicates_are_merged(self):
        ips = [f"8.8.8.{index}" for index in range(1, 6)]
        assert len(bulkscan.check_targets(ips + ips, 5)) == 5
        with pytest.raises(bulkscan.BulkRejected) as refused:
            bulkscan.check_targets(ips + ["8.8.4.4"], 5)
        assert refused.value.reason == "too_many" and refused.value.count == 6

    def test_absurdly_long_lists_are_not_even_parsed(self):
        with pytest.raises(bulkscan.BulkRejected) as refused:
            bulkscan.check_targets(["not-an-ip"] * 500, 5)
        assert refused.value.reason == "too_many"


class TestManager:
    def test_engine_gets_only_validated_ips_on_stdin_and_fixed_arguments(self):
        manager, seen = manager_with([host("8.8.8.8", 22), host("1.1.1.1"), DONE])
        snapshot = finished(manager.start(["8.8.8.8", " 1.1.1.1 "], "t"))
        assert seen["process"].stdin.getvalue() == b"8.8.8.8\n1.1.1.1\n"
        args = seen["args"]
        assert args[0] == "/fake/ipscope-scan" and args[1:3] == ["-ports", "22,80,443"]
        assert "-allow-reserved" not in args and "8.8.8.8" not in args  # IP 는 인자로 넘기지 않는다
        assert args[args.index("-rate") + 1] == str(config.BULK_SCAN_RATE)
        assert snapshot["status"] == "done" and snapshot["hosts_done"] == 2 and snapshot["progress"] == {"done": 6, "total": 6}
        assert snapshot["hosts"] == [{"ip": "8.8.8.8", "ip_class": "public", "open": [{"port": 22, "latency_ms": 1.3}]}]

    def test_only_hosts_with_open_ports_are_listed_and_paged_with_after(self):
        manager, _ = manager_with([host("8.8.8.8", 22), host("1.1.1.1", 80, 443), host("9.9.9.9"), DONE])
        job = manager.start(["8.8.8.8", "1.1.1.1", "9.9.9.9"], "t")
        finished(job)
        assert [entry["ip"] for entry in job.snapshot(after=1)["hosts"]] == ["1.1.1.1"]
        assert job.snapshot(after=99)["hosts"] == [] and job.snapshot()["next"] == 2 and job.snapshot()["open_hosts"] == 2

    def test_open_ports_show_up_before_the_host_is_finished(self):
        hold = threading.Event()
        lines = [
            {"type": "open", "ip": "8.8.8.8", "port": 443, "ms": 2.26},
            {"type": "open", "ip": "8.8.8.8", "port": 22, "ms": "x"},
            {"type": "open", "ip": "8.8.8.8", "port": 22, "ms": 5},  # 같은 포트가 두 번
            {"type": "open", "ip": "6.6.6.6", "port": 22, "ms": 1},  # 요청하지 않은 IP
            {"type": "open", "ip": "8.8.8.8", "port": 9999, "ms": 1},  # 요청하지 않은 포트
            {"type": "open", "ip": "8.8.8.8", "port": True, "ms": 1}, {"type": "open", "ip": HOSTILE, "port": 22}, {"type": "open"},
        ]
        manager, _ = manager_with(lines, hold=hold)
        job = manager.start(["8.8.8.8", "1.1.1.1"], "t")
        for _ in range(200):
            if job.snapshot()["partial"]:
                break
            time.sleep(0.01)
        time.sleep(0.05)
        snapshot = job.snapshot()
        expected = {"ip": "8.8.8.8", "ip_class": "public", "open": [{"port": 22, "latency_ms": None}, {"port": 443, "latency_ms": 2.3}]}
        assert snapshot["partial"] == [expected] and snapshot["hosts"] == [] and snapshot["status"] == "running"
        assert HOSTILE not in json.dumps(snapshot)
        # 취소하면 확인하다 만 호스트도 결과에 남는다 — 일부만 확인했다는 표시와 함께.
        ended = manager.cancel(job.id).snapshot()
        assert ended["status"] == "cancelled" and ended["partial"] == [] and ended["hosts"] == [dict(expected, partial=True)]

    def test_the_host_line_replaces_what_was_found_so_far(self):
        lines = [{"type": "open", "ip": "8.8.8.8", "port": 22, "ms": 1}, host("8.8.8.8", 22, 80), {"type": "open", "ip": "8.8.8.8", "port": 443, "ms": 1}, host("1.1.1.1"), DONE]
        manager, _ = manager_with(lines)
        snapshot = finished(manager.start(["8.8.8.8", "1.1.1.1"], "t"))
        assert snapshot["partial"] == [] and [entry["port"] for entry in snapshot["hosts"][0]["open"]] == [22, 80]
        assert "partial" not in snapshot["hosts"][0] and len(snapshot["hosts"]) == 1

    def test_results_so_far_survive_an_engine_that_dies(self):
        manager, _ = manager_with([{"type": "open", "ip": "1.1.1.1", "port": 80, "ms": 1}], code=2, stderr=b"ipscope-scan: x")
        snapshot = finished(manager.start(["8.8.8.8", "1.1.1.1"], "t"))
        assert snapshot["status"] == "error" and snapshot["hosts"] == [{"ip": "1.1.1.1", "ip_class": "public", "open": [{"port": 80, "latency_ms": 1.0}], "partial": True}]

    def test_latest_job_is_offered_so_a_reopened_screen_can_pick_it_up(self):
        manager, _ = manager_with([host("8.8.8.8", 22), host("1.1.1.1"), DONE], ttl=50, clock=lambda: clock[0])
        clock = [0.0]
        assert manager.latest() is None
        job = manager.start(["8.8.8.8", "1.1.1.1"], "t")
        finished(job)
        assert manager.latest() is job
        clock[0] = 60.0
        assert manager.latest() is None

    def test_engine_output_is_not_trusted(self):
        lines = [
            host("6.6.6.6", 22),  # 요청하지 않은 IP
            {"type": "host", "ip": "8.8.8.8", "open": [{"port": 22, "ms": "x"}, {"port": 9999, "ms": 1}, {"port": "80"}, {"port": True}, "x", {"port": 22, "ms": 1}]},
            host("8.8.8.8", 80),  # 같은 IP 가 두 번
            {"type": "host", "ip": HOSTILE, "open": [{"port": 22, "ms": 1}]},
            {"type": "progress", "probes_done": 10**9}, {"type": "progress", "probes_done": "many"}, {"type": "weird"},
            b"not json\n", b"[1, 2]\n", b'"text"\n', DONE,
        ]
        manager, _ = manager_with(lines)
        snapshot = finished(manager.start(["8.8.8.8", "1.1.1.1"], "t"))
        assert snapshot["hosts"] == [{"ip": "8.8.8.8", "ip_class": "public", "open": [{"port": 22, "latency_ms": None}]}]
        assert snapshot["hosts_done"] == 1 and snapshot["status"] == "done" and HOSTILE not in json.dumps(snapshot)

    def test_engine_that_dies_is_an_error_with_a_short_clean_message(self):
        manager, _ = manager_with([host("8.8.8.8", 22)], code=2, stderr=("ipscope-scan: 고장 \x1b[31m" + "x" * 900 + "\n둘째 줄").encode())
        snapshot = finished(manager.start(["8.8.8.8", "1.1.1.1"], "t"))
        assert snapshot["status"] == "error" and snapshot["ok"] is False
        assert snapshot["error"].startswith("ipscope-scan: 고장") and len(snapshot["error"]) <= 200
        assert "\x1b" not in snapshot["error"] and "둘째" not in snapshot["error"]
        assert snapshot["open_hosts"] == 1  # 그때까지 찾은 것은 남는다

    def test_engine_that_cannot_be_launched_is_an_error(self):
        def launch(args):
            raise OSError("no such file")

        manager = bulkscan.BulkManager(engine="/fake/ipscope-scan", launch=launch, scopes={"t": [22]})
        snapshot = finished(manager.start(["8.8.8.8"], "t"))
        assert snapshot["status"] == "error" and "OSError" in snapshot["error"]

    def test_cancel_stops_the_engine(self):
        hold = threading.Event()
        manager, seen = manager_with([host("8.8.8.8", 22)], hold=hold)
        job = manager.start(["8.8.8.8", "1.1.1.1"], "t")
        assert wait_until(lambda: job.snapshot()["hosts_done"] == 1)
        assert manager.cancel(job.id) is job
        snapshot = finished(job)
        assert seen["process"].terminated and snapshot["status"] == "cancelled" and snapshot["cancel_requested"] is True
        assert snapshot["open_hosts"] == 1 and manager.cancel("nope") is None

    def test_time_limit_stops_the_engine(self):
        hold = threading.Event()
        manager, seen = manager_with([], hold=hold, timeout=0.05)
        snapshot = finished(manager.start(["8.8.8.8"], "t"))
        assert seen["process"].terminated and snapshot["status"] == "error" and "시간 제한" in snapshot["error"]

    def test_one_job_at_a_time(self):
        hold = threading.Event()
        manager, _ = manager_with([], hold=hold)
        job = manager.start(["8.8.8.8"], "t")
        with pytest.raises(bulkscan.BulkBusy) as busy:
            manager.start(["1.1.1.1"], "t")
        assert busy.value.job_id == job.id
        manager.cancel(job.id)
        finished(job)

    def test_refusals_never_launch_anything(self):
        launched = []
        manager = bulkscan.BulkManager(engine="/fake/x", launch=lambda args: launched.append(args), scopes={"t": [22]}, max_ips=2)
        for ips, scope, error in [
            (["127.0.0.1"], "t", bulkscan.BulkRejected), (["x"], "t", bulkscan.BulkRejected), ([], "t", bulkscan.BulkRejected),
            (["8.8.8.8", "1.1.1.1", "9.9.9.9"], "t", bulkscan.BulkRejected), (["8.8.8.8"], "nmap_all", bulkscan.UnknownScope),
            (["8.8.8.8"], None, bulkscan.UnknownScope),
        ]:
            with pytest.raises(error):
                manager.start(ips, scope)
        assert launched == []

    def test_without_an_engine_nothing_starts(self):
        manager = bulkscan.BulkManager(engine=None)
        assert manager.available is False
        with pytest.raises(bulkscan.BulkUnavailable):
            manager.start(["8.8.8.8"], "common")

    def test_default_scopes_leave_out_nmap(self):
        assert set(bulkscan.BulkManager(engine=None).scopes) == {"common", "top100"}

    def test_finished_jobs_are_forgotten_after_the_ttl(self):
        now = [0.0]
        manager, _ = manager_with([DONE], clock=lambda: now[0], ttl=60)
        job = manager.start(["8.8.8.8"], "t")
        finished(job)
        assert manager.get(job.id) is job
        now[0] = 61
        assert manager.get(job.id) is None

    def test_engine_is_only_looked_for_in_the_fixed_place(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "BULK_SCAN_BINARY", str(tmp_path / "ipscope-scan"))
        assert bulkscan.find_engine() is None
        (tmp_path / "ipscope-scan").write_text("#!/bin/sh\n")
        assert bulkscan.find_engine() is None  # 실행 권한이 없다
        (tmp_path / "ipscope-scan").chmod(0o755)
        assert bulkscan.find_engine() == str(tmp_path / "ipscope-scan")


class TestEndpoints:
    @pytest.fixture()
    def hold(self):
        event = threading.Event()
        yield event
        event.set()

    @pytest.fixture()
    def bulk_manager(self, hold):
        self_lines = [host("8.8.8.8", 22)]
        manager, seen = manager_with(self_lines, hold=hold, on_finish=audit.bulk_scan_end, max_ips=4)
        manager.seen = seen
        return manager

    def start(self, call, ips=("8.8.8.8", "10.0.0.5")):
        return call("POST", "/api/bulk-scan", json={"ips": list(ips), "scope": "t", "confirm": True})

    @pytest.mark.parametrize("confirm", [None, False, "true", 1, "yes"])
    def test_never_starts_without_confirm_true(self, call, bulk_manager, confirm):
        body = {"ips": ["8.8.8.8"], "scope": "t"}
        if confirm is not None:
            body["confirm"] = confirm
        answer = call("POST", "/api/bulk-scan", json=body)
        assert answer.status_code == 400 and "confirm" in answer.get_json()["error"] and "process" not in bulk_manager.seen

    def test_start_progress_cancel(self, call, bulk_manager, log_file):
        answer = self.start(call)
        body = answer.get_json()
        assert answer.status_code == 202 and body["ok"] is True and body["status"] == "running"
        assert (body["hosts_total"], body["ports"], body["total"], body["private"], body["warning"]) == (2, 3, 6, 1, "internal_target")
        job_id = body["job_id"]
        assert wait_until(lambda: call("GET", f"/api/bulk-scan/{job_id}").get_json()["open_hosts"] == 1)
        status = call("GET", f"/api/bulk-scan/{job_id}").get_json()
        assert status["status"] == "running" and status["hosts"][0]["ip"] == "8.8.8.8" and status["origin"] == "active"
        assert call("GET", f"/api/bulk-scan/{job_id}?after=1").get_json()["hosts"] == []
        assert self.start(call).status_code == 409 and self.start(call).get_json()["job_id"] == job_id
        cancelled = call("DELETE", f"/api/bulk-scan/{job_id}").get_json()
        assert cancelled["cancel_requested"] is True
        assert wait_until(lambda: call("GET", f"/api/bulk-scan/{job_id}").get_json()["status"] == "cancelled")
        assert wait_until(lambda: "bulk_scan_end" in log_file.read_text(encoding="utf-8"))
        log = log_file.read_text(encoding="utf-8")
        assert f"bulk_scan_start job={job_id} scope=t hosts=2 ports=3 private=1 origin=active active_scan=yes" in log
        assert f"bulk_scan_targets job={job_id} ips=8.8.8.8,10.0.0.5" in log
        assert f"bulk_scan_end job={job_id} status=cancelled hosts=1/2 open_hosts=1" in log
        assert log.index("bulk_scan_start") < log.index("bulk_scan_end")

    def test_refused_lists_say_why_and_name_the_entries(self, call, bulk_manager):
        for ips, reason, items in [
            (["8.8.8.8", "example.com"], "invalid", ["example.com"]), (["8.8.8.8", "127.0.0.1"], "reserved", ["127.0.0.1"]),
            ([], "empty", []), ([f"8.8.8.{index}" for index in range(1, 6)], "too_many", []),
        ]:
            for path in ("/api/bulk-scan", "/api/bulk-scan/check"):
                answer = call("POST", path, json={"ips": ips, "scope": "t", "confirm": True})
                assert answer.status_code == 400 and answer.get_json()["reason"] == reason and answer.get_json()["items"] == items, (path, reason)
        assert "process" not in bulk_manager.seen

    def test_unknown_scope_is_refused(self, call, bulk_manager):
        for scope in ("nmap_all", "", None, 5):
            assert call("POST", "/api/bulk-scan", json={"ips": ["8.8.8.8"], "scope": scope, "confirm": True}).status_code == 400
            assert call("POST", "/api/bulk-scan/check", json={"ips": ["8.8.8.8"], "scope": scope}).status_code == 400

    def test_check_counts_without_starting_or_logging(self, call, bulk_manager, log_file, http):
        body = call("POST", "/api/bulk-scan/check", json={"ips": ["8.8.8.8", "10.0.0.5", "8.8.8.8"], "scope": "t"}).get_json()
        assert body == {"ok": True, "available": True, "scope": "t", "ports": 3, "hosts_total": 2, "total": 6, "private": 1}
        assert "process" not in bulk_manager.seen and http.calls == []
        assert not log_file.exists() or "bulk_scan" not in log_file.read_text(encoding="utf-8")

    def test_needs_the_session_token_and_same_origin(self, call, bulk_manager):
        body = {"ips": ["8.8.8.8"], "scope": "t", "confirm": True}
        assert call("POST", "/api/bulk-scan", json=body, token=None).status_code == 403
        assert call("POST", "/api/bulk-scan", json=body, origin="https://evil.example").status_code == 403
        assert call("POST", "/api/bulk-scan", json=body, host="http://evil.example").status_code in (400, 403)
        assert call("POST", "/api/bulk-scan/check", json=body, token=None).status_code == 403
        assert call("GET", "/api/bulk-scan/x", token=None).status_code == 403 and call("DELETE", "/api/bulk-scan/x", token=None).status_code == 403
        assert call("POST", "/api/bulk-scan", data="ips=8.8.8.8&confirm=true", content_type="application/x-www-form-urlencoded").status_code in (400, 415)
        assert "process" not in bulk_manager.seen

    def test_unknown_job_and_bad_after(self, call, bulk_manager):
        assert call("GET", "/api/bulk-scan/nope").status_code == 404 and call("DELETE", "/api/bulk-scan/nope").status_code == 404
        job_id = self.start(call).get_json()["job_id"]
        for bad in ("-1", "x", "1.5", "9" * 20):
            assert call("GET", f"/api/bulk-scan/{job_id}?after={bad}").status_code == 400
        call("DELETE", f"/api/bulk-scan/{job_id}")

    def test_config_says_whether_it_can_be_used_without_the_path(self, call, bulk_manager):
        shown = call("GET", "/api/config").get_json()["bulk_scan"]
        assert shown == {"available": True, "max_ips": 4, "scopes": [{"name": "t", "label": "t", "ports": 3}], "job_id": None}
        assert "ipscope-scan" not in call("GET", "/api/config").get_data(as_text=True)

    def test_oversized_bodies_are_refused(self, call, bulk_manager):
        answer = call("POST", "/api/bulk-scan", data=b'{"ips": ["' + b"8" * (5 * 1024 * 1024) + b'"]}', content_type="application/json")
        assert answer.status_code == 413 and answer.get_json()["ok"] is False


class TestWithoutEngine:
    def test_api_says_unavailable(self, call):
        assert call("GET", "/api/config").get_json()["bulk_scan"]["available"] is False
        answer = call("POST", "/api/bulk-scan", json={"ips": ["8.8.8.8"], "scope": "common", "confirm": True})
        assert answer.status_code == 503 and "엔진" in answer.get_json()["error"]


@needs_engine
class TestRealEngine:
    """빌드된 엔진을 이 컴퓨터 안의 리스너에 대고 실제로 돌린다."""

    @pytest.fixture()
    def listeners(self):
        sockets = []
        for _ in range(2):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sock.listen(16)
            sockets.append(sock)
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        yield [sock.getsockname()[1] for sock in sockets], closed_port
        for sock in sockets:
            sock.close()

    def test_finds_open_ports_through_the_manager(self, listeners):
        open_ports, closed_port = listeners
        manager = bulkscan.BulkManager(scopes={"t": open_ports + [closed_port]}, allow_reserved=True)
        snapshot = finished(manager.start(["127.0.0.1"], "t"))
        assert snapshot["status"] == "done" and snapshot["error"] is None
        assert [entry["port"] for entry in snapshot["hosts"][0]["open"]] == sorted(open_ports)
        assert snapshot["progress"] == {"done": 3, "total": 3}

    def test_engine_itself_refuses_reserved_ranges_and_bad_input(self):
        for text in ("127.0.0.1\n", "169.254.169.254\n", "example.com\n", "8.8.8.8/24\n", ""):
            done = subprocess.run([ENGINE, "-ports", "9"], input=text, capture_output=True, text=True, timeout=20)
            assert done.returncode == 2 and done.stdout == "", text
        for ports in ("0", "70000", "http", ""):
            done = subprocess.run([ENGINE, "-ports", ports, "-allow-reserved"], input="127.0.0.1\n", capture_output=True, text=True, timeout=20)
            assert done.returncode == 2, ports

    def test_app_never_passes_the_test_only_flag(self):
        assert "-allow-reserved" not in bulkscan.BulkManager().command(bulkscan.BulkJob([("8.8.8.8", "public")], "common", [80]))
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        assert "allow_reserved" not in source


class TestEngineSource:
    def test_uses_only_the_standard_library_and_sends_no_data(self):
        source = (ROOT / "goscan" / "main.go").read_text(encoding="utf-8")
        imports = source[source.index("import (") : source.index(")", source.index("import ("))]
        assert all("." not in line.strip().strip('"').split("/")[0] for line in imports.splitlines()[1:] if line.strip())
        assert "require" not in (ROOT / "goscan" / "go.mod").read_text(encoding="utf-8")
        assert ".Write(" not in source.replace("out.Write(", "") and "os/exec" not in source

    @pytest.mark.skipif(GO is None, reason="Go 가 설치돼 있지 않음")
    def test_go_tests_pass(self):
        done = subprocess.run([GO, "test", "./..."], cwd=str(ROOT / "goscan"), capture_output=True, text=True, timeout=300, env=dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="-mod=mod"))
        assert done.returncode == 0, done.stdout + done.stderr


class TestSettings:
    def test_defaults_and_limits(self):
        assert config.BULK_SCAN_MAX_IPS == 5000 and config.BULK_SCAN_RATE == 1000 and config.BULK_SCAN_SCOPES == ("common", "top100")
        assert config.parse_bulk_setting("X", " 300 ", 5000, 1, 65536) == 300 and config.parse_bulk_setting("X", "", 5000, 1, 65536) == 5000
        for bad in ("0", "65537", "many", "-1", "1.5"):
            with pytest.raises(ValueError):
                config.parse_bulk_setting("IPSCOPE_BULK_SCAN_MAX_IPS", bad, 5000, 1, 65536)

    def test_built_engine_is_not_committed_and_start_files_build_it(self):
        assert "bin/" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        assert '"$GO" build' in (ROOT / "start.sh").read_text(encoding="utf-8")
        assert b"go build" in (ROOT / "start.bat").read_bytes()

    def test_readme_explains_the_feature_and_its_rules(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("대량 포트 스캔", "Go", "인가된 대상", "IPSCOPE_BULK_SCAN_MAX_IPS", "IPSCOPE_BULK_SCAN_RATE"):
            assert needle in readme, needle


@pytest.fixture(scope="module")
def played():
    if NODE is None:
        pytest.skip("node 가 없어 화면 코드를 실행해 볼 수 없음")
    result = subprocess.run([NODE, str(ROOT / "tests" / "bulk_scenarios.js")], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


class TestScreen:
    def test_without_the_engine_the_panel_is_locked_and_says_why(self, played):
        panel = played["unavailable"]
        assert panel["summary"] == "사용 불가 — 스캔 엔진 없음" and panel["unavailableHidden"] is False
        assert panel["inputDisabled"] and panel["startDisabled"] and played["unavailableRequests"] == 0

    def test_with_the_engine_the_panel_is_ready(self, played):
        panel = played["available"]
        assert panel["summary"] == "한 번에 최대 5개" and panel["unavailableHidden"] and not panel["startDisabled"]
        assert played["scopes"] == [["common", "Common (30개 포트)"], ["top100", "Top 100 (100개 포트)"]]

    def test_bad_lists_show_the_reason_and_never_open_the_dialog(self, played):
        assert played["empty"]["error"] == "스캔할 IP를 넣으세요." and not played["empty"]["modalOpen"]
        assert played["invalid"]["error"].startswith("올바른 IP 주소가 아닌 항목") and "example.com" in played["invalid"]["errorItems"]
        assert not played["invalid"]["modalOpen"] and not played["tooMany"]["panel"]["modalOpen"]
        assert played["tooMany"]["count"] == "6개 — 최대 5개를 넘습니다" and played["startsBeforeConfirm"] == 0

    def test_dialog_shows_what_will_be_scanned(self, played):
        modal = played["modal"]
        assert modal["open"] and (modal["hosts"], modal["scope"], modal["total"]) == ("IP 3개", "Common (30개 포트)", "최대 90번")
        assert modal["internal"].startswith("내부망 대상이 1개") and modal["count"] == "3개"

    def test_nothing_starts_until_the_box_is_ticked_and_run_is_pressed(self, played):
        assert played["modal"]["confirmDisabled"] is True and played["modal"]["agreeChecked"] is False
        assert played["startsWithoutAgree"] == 0 and played["afterCancel"] == {"modalOpen": False, "starts": 0}
        assert played["startsAfterClosedModal"] == 0 and played["agreeResetOnReopen"] is False
        assert played["confirmEnabledAfterAgree"] is True
        assert played["startBody"] == {"ips": ["8.8.8.8", "1.1.1.1", "10.0.0.5"], "scope": "common", "confirm": True}

    def test_progress_then_done(self, played):
        running, midway, done = played["running"], played["midway"], played["done"]
        # 진행률은 확인한 포트 수로 센다: 큰 숫자(퍼센트)와 "포트 몇 개 중 몇 개".
        assert running["text"] == "스캔 중 — 포트 0/90개 확인 · IP 0/3개 완료" and running["percent"] == "0%"
        assert running["summary"] == "스캔 중… 0%" and running["inputDisabled"] and not running["cancelHidden"]
        assert midway["text"].startswith("스캔 중 — 포트 60/90개 확인 · IP 2/3개 완료") and midway["percent"] == "66%"
        assert midway["summary"] == "스캔 중… 66%" and midway["exportDisabled"] == [True, True]
        assert done["percent"] == "100%"
        assert played["pollUsesAfter"] == "GET /api/bulk-scan/job1?after=2"
        # 확인 중인 호스트에서 찾은 포트도 바로 보인다. 확인이 끝나면 "확인 중" 표시가 없어진다.
        assert midway["rows"] == [["8.8.8.8", "공인", "53, 443"], [HOSTILE, "", "80"], ["10.0.0.5", "내부망", "22 · 확인 중"]]
        assert midway["resultText"] == "열린 포트가 있는 IP 3개"
        assert done["text"] == "스캔 완료 — IP 3/3개" and done["resultText"] == "열린 포트가 있는 IP 3개"
        assert done["cancelHidden"] and done["exportDisabled"] == [False, False] and not done["inputDisabled"]
        assert done["rows"][0] == ["8.8.8.8", "공인", "53, 443"] and done["rows"][2] == ["10.0.0.5", "내부망", "22"]
        assert played["pollingStopped"] is True

    def test_server_values_are_text_only_and_odd_rows_are_dropped(self, played):
        assert played["done"]["rows"][1] == [HOSTILE, "", "80"] and len(played["done"]["rows"]) == 3
        assert played["failed"]["text"] == f"스캔 실패 — 엔진 오류 {HOSTILE}" and played["hostileAsText"] is True
        script = (ROOT / "static" / "bulk.js").read_text(encoding="utf-8")
        assert "innerHTML" not in script and "insertAdjacentHTML" not in script

    def test_exports(self, played):
        exported = played["json"]
        assert exported["kind"] == "bulk_port_scan" and exported["origin"] == "active" and exported["open_hosts"] == 3
        assert exported["hosts"][0] == {"ip": "8.8.8.8", "ip_class": "public", "open_ports": [53, 443], "complete": True}
        assert played["csv"][0] == "ip,ip_class,open_port_count,open_ports,complete" and played["csv"][1] == "8.8.8.8,public,2,53 443,yes"
        assert played["csvFormulaGuard"].startswith("'=cmd()")

    def test_clicking_a_result_only_does_a_passive_lookup(self, played):
        assert played["rowClick"] == {"input": "8.8.8.8", "lookups": 1, "scans": 0}

    def test_remaining_time_is_estimated_from_ports_done(self):
        script = (ROOT / "static" / "bulk.js").read_text(encoding="utf-8")
        start = script.index("function bulkRemainingText(")
        body = script[start : script.index("\n}\n", start)]
        assert "(total - done)) / done" in body and "남은 시간 약" in body
        assert 'id="bulk-percent"' in (ROOT / "templates" / "index.html").read_text(encoding="utf-8")

    def test_a_reopened_screen_picks_up_the_job_the_server_still_has(self, played):
        resumed = played["resumed"]
        assert resumed["text"] == "취소됨 — IP 1/4개까지 확인" and resumed["exportDisabled"] == [False, False]
        assert resumed["rows"] == [["4.4.4.4", "공인", "80"], ["5.5.5.5", "공인", "22 · 일부 포트만 확인"]]
        assert played["resumedExport"] == [True, False] and played["resumedCsv"] == "5.5.5.5,public,1,22,no"
        assert played["resumeOnlyOnce"] is True

    def test_cancel(self, played):
        assert played["cancelRequest"] is True and played["cancelled"]["text"].startswith("취소됨")
        assert not played["cancelled"]["startDisabled"] and played["cancelled"]["rows"] == []

    def test_a_running_job_is_shown_instead_of_starting_another(self, played):
        adopted = played["adopted"]
        assert adopted["error"].startswith("이미 진행 중인 대량 스캔이 있어") and adopted["text"].startswith("스캔 중 — 포트 30/120개 확인 · IP 1/4개 완료") and adopted["percent"] == "25%"
        assert adopted["rows"] == [["4.4.4.4", "공인", "80"]]

    def test_page_loads_the_script_without_inline_code(self):
        page = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
        assert "filename='bulk.js'" in page and page.index("filename='app.js'") < page.index("filename='bulk.js'")
        assert 'id="bulk-modal-agree"' in page and 'id="bulk-modal-confirm" type="button" class="button button-danger" disabled' in page
