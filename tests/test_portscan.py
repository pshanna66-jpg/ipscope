"""포트 스캔 엔진과 작업 관리 테스트 (스펙 4.2.1).

실제 접속 시험은 이 PC의 127.0.0.1 에 잠깐 열어 둔 임시 리스너에만 한다.
"""
import socket
import threading
import time

import pytest

import config
from scanner import portscan
from conftest import WAIT, wait_until
from scanner.portscan import ScanManager


def wait_finished(job, timeout=WAIT):
    assert wait_until(lambda: job.snapshot()["status"] != "running", timeout), "스캔이 제때 끝나지 않음"
    return job.snapshot()


@pytest.fixture()
def listeners():
    """127.0.0.1 에 임시로 연 TCP 리스너 3개. 테스트가 끝나면 닫는다."""
    sockets = []
    for _ in range(3):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        sockets.append(sock)
    yield [sock.getsockname()[1] for sock in sockets]
    for sock in sockets:
        sock.close()


@pytest.fixture()
def closed_ports():
    """방금까지 비어 있던 포트 5개 (열었다가 바로 닫아서 번호만 얻는다)."""
    ports = []
    for _ in range(5):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
    return ports


class Gate:
    """가짜 프로브. release() 전까지 접속 시도를 붙잡아 둔다."""

    def __init__(self, open_ports=()):
        self.open_ports = set(open_ports)
        self.calls = []
        self.started = threading.Semaphore(0)
        self._release = threading.Event()
        self._lock = threading.Lock()

    def __call__(self, ip, port, timeout):
        with self._lock:
            self.calls.append((ip, port, timeout))
        self.started.release()
        self._release.wait(timeout=WAIT)
        return 1.0 if port in self.open_ports else None

    def release(self):
        self._release.set()


class TestConfig:
    def test_scope_lists_match_spec(self):
        assert set(config.SCAN_SCOPES) == {"common", "top100"}  # ALL 은 MVP 에 없다
        assert len(config.SCAN_PORTS_COMMON) == 30
        assert len(config.SCAN_PORTS_TOP100) == 100
        for ports in config.SCAN_SCOPES.values():
            assert len(set(ports)) == len(ports)
            assert all(type(port) is int and 0 < port < 65536 for port in ports)
        for port in (22, 80, 443, 3389):
            assert port in config.SCAN_PORTS_COMMON and port in config.SCAN_PORTS_TOP100

    def test_timeouts_and_limits_match_spec(self):
        assert config.SCAN_CONNECT_TIMEOUT == 1.5
        assert config.SCAN_MAX_WORKERS == 100
        assert config.SCAN_JOB_TTL == 600
        manager = ScanManager()
        assert (manager.connect_timeout, manager.max_workers, manager.ttl) == (1.5, 100, 600)


class TestProbeWithLocalListeners:
    def test_open_port_returns_latency(self, listeners):
        latency = portscan.probe_port("127.0.0.1", listeners[0], 1.5)
        assert isinstance(latency, float) and 0 <= latency < 1500

    def test_closed_port_returns_none(self, closed_ports):
        assert portscan.probe_port("127.0.0.1", closed_ports[0], 1.5) is None

    def test_unreachable_target_times_out_as_closed(self, monkeypatch):
        def slow(address, timeout):
            raise socket.timeout("timed out")

        monkeypatch.setattr(portscan.socket, "create_connection", slow)
        assert portscan.probe_port("203.0.113.1", 80, 0.1) is None


class TestScanWithLocalListeners:
    def test_finds_exactly_the_listening_ports(self, listeners, closed_ports):
        manager = ScanManager(scopes={"local": listeners + closed_ports}, allow_reserved=True, identify=None)
        job = manager.start("127.0.0.1", "local")
        result = wait_finished(job)

        assert result["status"] == "done" and result["ok"] is True
        assert result["progress"] == {"done": 8, "total": 8}
        assert [entry["port"] for entry in result["ports"]] == sorted(listeners)
        assert result["origin"] == "active" and result["cached"] is False
        assert result["ip"] == "127.0.0.1" and result["scope"] == "local"
        assert result["started_at"].endswith("Z") and result["finished_at"].endswith("Z")
        for entry in result["ports"]:
            assert list(entry) == ["port", "service", "latency_ms", "banner", "tls", "ssh"]  # 스펙 4.2.5
            assert isinstance(entry["latency_ms"], float)

    def test_listener_closed_before_scan_is_not_reported(self, listeners, closed_ports):
        manager = ScanManager(scopes={"local": closed_ports}, allow_reserved=True, identify=None)
        result = wait_finished(manager.start("127.0.0.1", "local"))
        assert result["ports"] == [] and result["progress"] == {"done": 5, "total": 5}

    def test_scans_many_ports_concurrently(self, listeners):
        # 닫힌 포트 200개 + 열린 포트 3개를 100개 스레드로 금방 끝낸다.
        low = [port for port in range(20000, 20200) if port not in listeners]
        manager = ScanManager(scopes={"local": low + listeners}, allow_reserved=True, identify=None)
        started = time.monotonic()
        result = wait_finished(manager.start("127.0.0.1", "local"))
        assert time.monotonic() - started < 5
        assert result["progress"]["done"] == len(low) + 3
        assert set(listeners) <= {entry["port"] for entry in result["ports"]}

    def test_ipv6_loopback(self):
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.bind(("::1", 0))
        except OSError:
            pytest.skip("이 환경에는 IPv6 루프백이 없음")
        sock.listen(4)
        try:
            port = sock.getsockname()[1]
            manager = ScanManager(scopes={"local": [port]}, allow_reserved=True, identify=None)
            result = wait_finished(manager.start("::1", "local"))
            assert [entry["port"] for entry in result["ports"]] == [port]
        finally:
            sock.close()


class TestTargetPolicy:
    @pytest.mark.parametrize(
        "ip", ["127.0.0.1", "127.8.8.8", "169.254.169.254", "224.0.0.1", "240.0.0.1", "0.0.0.0",
               "255.255.255.255", "::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1"]
    )
    def test_reserved_targets_are_refused_without_any_probe(self, ip):
        gate = Gate()
        manager = ScanManager(probe=gate)
        with pytest.raises(portscan.ScanRefused):
            manager.start(ip, "common")
        assert gate.calls == []

    @pytest.mark.parametrize("ip", ["example.com", "8.8.8.8:80", "8.8.8.0/24", "", None, 134744072])
    def test_invalid_ip_is_rejected(self, ip):
        gate = Gate()
        with pytest.raises(ValueError):
            ScanManager(probe=gate).start(ip, "common")
        assert gate.calls == []

    @pytest.mark.parametrize("scope", ["all", "ALL", "", None, 5, ["common"], "1-65535"])
    def test_unknown_scope_is_rejected(self, scope):
        gate = Gate()
        with pytest.raises(portscan.UnknownScope):
            ScanManager(probe=gate).start("8.8.8.8", scope)
        assert gate.calls == []

    @pytest.mark.parametrize("ip, ip_class", [("8.8.8.8", "public"), ("192.168.0.10", "private"), ("10.1.2.3", "private")])
    def test_public_and_private_targets_are_allowed(self, ip, ip_class):
        probed = []
        manager = ScanManager(probe=lambda ip_, port, timeout: probed.append((ip_, port, timeout)))
        result = wait_finished(manager.start(ip, "common"))
        assert result["ip_class"] == ip_class and result["status"] == "done"
        assert sorted(port for _, port, _ in probed) == sorted(config.SCAN_PORTS_COMMON)
        assert {(ip_, timeout) for ip_, _, timeout in probed} == {(ip, 1.5)}

    def test_top100_probes_100_ports(self):
        probed = []
        manager = ScanManager(probe=lambda ip, port, timeout: probed.append(port))
        result = wait_finished(manager.start("8.8.8.8", "top100"))
        assert result["progress"] == {"done": 100, "total": 100}
        assert sorted(probed) == sorted(config.SCAN_PORTS_TOP100)


class TestJobManagement:
    def test_progress_and_open_ports_appear_while_running(self):
        release = {port: threading.Event() for port in (1, 2, 3, 4)}

        def probe(ip, port, timeout):
            release[port].wait(timeout=WAIT)
            return 2.5 if port in (2, 4) else None

        manager = ScanManager(scopes={"t": [1, 2, 3, 4]}, probe=probe)
        job = manager.start("8.8.8.8", "t")
        assert job.snapshot()["status"] == "running"
        assert job.snapshot()["progress"] == {"done": 0, "total": 4}

        release[2].set()
        assert wait_until(lambda: job.snapshot()["progress"]["done"] == 1)
        partial = job.snapshot()
        assert partial["status"] == "running"
        assert [entry["port"] for entry in partial["ports"]] == [2]  # 발견 즉시 보인다

        for event in release.values():
            event.set()
        final = wait_finished(job)
        assert final["progress"] == {"done": 4, "total": 4}
        assert [(entry["port"], entry["latency_ms"]) for entry in final["ports"]] == [(2, 2.5), (4, 2.5)]

    def test_only_one_scan_at_a_time(self):
        gate = Gate()
        manager = ScanManager(scopes={"t": [1, 2]}, probe=gate)
        first = manager.start("8.8.8.8", "t")
        with pytest.raises(portscan.ScanBusy) as busy:
            manager.start("1.1.1.1", "t")
        assert busy.value.job_id == first.id
        gate.release()
        wait_finished(first)
        second = manager.start("1.1.1.1", "t")  # 끝난 뒤에는 다시 시작할 수 있다
        assert second.id != first.id
        wait_finished(second)

    def test_cancel_stops_remaining_probes(self):
        gate = Gate()
        manager = ScanManager(scopes={"t": list(range(1, 51))}, probe=gate, max_workers=2, connect_timeout=0.5)
        job = manager.start("8.8.8.8", "t")
        assert gate.started.acquire(timeout=WAIT) and gate.started.acquire(timeout=WAIT)

        canceller = threading.Thread(target=manager.cancel, args=(job.id,))
        canceller.start()
        assert wait_until(job.cancel_event.is_set)
        gate.release()  # 진행 중이던 2개만 마저 끝난다
        canceller.join(timeout=WAIT)
        assert not canceller.is_alive()

        result = wait_finished(job)
        assert result["status"] == "cancelled"
        assert result["progress"]["done"] < 50
        assert len(gate.calls) <= 4  # 나머지 포트에는 접속을 시도하지 않았다
        assert result["finished_at"] is not None

    def test_cancel_after_completion_keeps_done(self):
        manager = ScanManager(scopes={"t": [1, 2]}, probe=lambda ip, port, timeout: None)
        job = manager.start("8.8.8.8", "t")
        wait_finished(job)
        assert manager.cancel(job.id).snapshot()["status"] == "done"

    def test_unknown_job(self):
        manager = ScanManager()
        assert manager.get("nope") is None and manager.cancel("nope") is None

    def test_job_ids_are_unguessable_and_unique(self):
        manager = ScanManager(scopes={"t": [1]}, probe=lambda ip, port, timeout: None)
        ids = set()
        for _ in range(5):
            job = manager.start("8.8.8.8", "t")
            wait_finished(job)
            ids.add(job.id)
        assert len(ids) == 5 and all(len(job_id) >= 16 for job_id in ids)

    def test_finished_job_is_removed_after_ten_minutes(self):
        now = [1000.0]
        manager = ScanManager(scopes={"t": [1]}, probe=lambda ip, port, timeout: None, clock=lambda: now[0])
        job = manager.start("8.8.8.8", "t")
        wait_finished(job)

        now[0] += 599
        assert manager.get(job.id) is job  # 10분 안에는 조회할 수 있다
        now[0] += 1
        assert manager.get(job.id) is None  # 10분이 지나면 정리된다

    def test_running_job_is_never_purged(self):
        now = [0.0]
        gate = Gate()
        manager = ScanManager(scopes={"t": [1]}, probe=gate, clock=lambda: now[0])
        job = manager.start("8.8.8.8", "t")
        now[0] += 100000
        assert manager.get(job.id) is job
        gate.release()
        wait_finished(job)

    def test_probe_crash_ends_job_as_error_with_fixed_message(self):
        def boom(ip, port, timeout):
            raise RuntimeError("/secret/path detail")

        finished = []
        manager = ScanManager(scopes={"t": [1, 2]}, probe=boom, on_finish=finished.append)
        result = wait_finished(manager.start("8.8.8.8", "t"))
        assert result["status"] == "error" and result["ok"] is False
        assert result["error"] == "스캔 중 내부 오류"
        assert wait_until(lambda: len(finished) == 1)
        wait_finished(manager.start("8.8.8.8", "t"))  # 에러로 끝난 작업이 다음 스캔을 막지 않는다

    def test_on_start_runs_before_any_probe_and_sees_a_running_job(self):
        """시작 기록은 스캔 스레드가 돌기 전에 남는다. 금방 끝나는 스캔에서도 순서가 뒤집히지 않는다."""
        events = []
        manager = ScanManager(
            scopes={"t": [1, 2]},
            probe=lambda ip, port, timeout: events.append(("probe", port)),
            on_finish=lambda snapshot: events.append(("finish", snapshot["status"])),
        )
        job = manager.start(
            "8.8.8.8", "t", on_start=lambda snapshot: events.append(("start", snapshot["status"], snapshot["progress"]))
        )
        wait_finished(job)
        assert wait_until(lambda: events[-1] == ("finish", "done"))
        assert events[0] == ("start", "running", {"done": 0, "total": 2})
        assert sorted(events[1:3]) == [("probe", 1), ("probe", 2)]

    def test_failing_on_start_does_not_leave_a_stuck_job(self):
        probed = []
        manager = ScanManager(scopes={"t": [1]}, probe=lambda ip, port, timeout: probed.append(port))

        def boom(snapshot):
            raise OSError("로그를 쓸 수 없음")

        with pytest.raises(OSError):
            manager.start("8.8.8.8", "t", on_start=boom)
        assert probed == []  # 기록을 못 남긴 스캔은 시작하지 않는다
        wait_finished(manager.start("8.8.8.8", "t"))  # 다음 스캔을 막지 않는다
        assert probed == [1]

    def test_on_finish_receives_final_snapshot(self):
        finished = []
        manager = ScanManager(scopes={"t": [1, 2]}, probe=lambda ip, port, timeout: 1.0, on_finish=finished.append)
        job = manager.start("8.8.8.8", "t")
        assert wait_until(lambda: len(finished) == 1)
        assert finished[0]["job_id"] == job.id and finished[0]["status"] == "done"
        assert len(finished[0]["ports"]) == 2
