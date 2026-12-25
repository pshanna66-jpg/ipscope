"""/api/scan 엔드포인트 3개와 그 규칙 테스트 (스펙 5장)."""
import socket
import time

import pytest

import audit
from scanner.portscan import ScanManager
from conftest import WAIT, wait_until
from test_portscan import Gate

OPEN_PORTS = {22, 443}


@pytest.fixture()
def probed():
    return []


@pytest.fixture()
def scan_manager(probed):
    """실제 패킷을 보내지 않는 가짜 프로브. 22·443 만 열린 것으로 답한다."""

    def probe(ip, port, timeout):
        probed.append((ip, port))
        return 12.3 if port in OPEN_PORTS else None

    return ScanManager(probe=probe, on_finish=audit.scan_end)


@pytest.fixture()
def start(call):
    def _start(ip="8.8.8.8", scope="common", confirm=True, **kwargs):
        body = {"ip": ip, "scope": scope, "confirm": confirm}
        return call("POST", "/api/scan", json=body, **kwargs)

    return _start


@pytest.fixture()
def poll(call):
    def _poll(job_id, timeout=WAIT):
        deadline = time.monotonic() + timeout
        while True:
            response = call("GET", f"/api/scan/{job_id}")
            body = response.get_json()
            if response.status_code != 200 or body["status"] != "running" or time.monotonic() > deadline:
                return response
            time.sleep(0.01)

    return _poll


class TestStart:
    def test_confirmed_scan_returns_202_and_job_id(self, start, poll, probed):
        response = start()
        assert response.status_code == 202
        body = response.get_json()
        assert body["ok"] is True and body["status"] == "running"
        assert body["ip"] == "8.8.8.8" and body["ip_class"] == "public"
        assert body["scope"] == "common" and body["total"] == 30
        assert "warning" not in body

        result = poll(body["job_id"]).get_json()
        assert result["status"] == "done"
        assert result["progress"] == {"done": 30, "total": 30}
        assert [entry["port"] for entry in result["ports"]] == [22, 443]
        assert result["ports"][0]["latency_ms"] == 12.3
        assert result["origin"] == "active" and result["cached"] is False
        assert len(probed) == 30 and {ip for ip, _ in probed} == {"8.8.8.8"}

    def test_top100_scope(self, start, poll):
        body = start(scope="top100").get_json()
        assert body["total"] == 100
        assert poll(body["job_id"]).get_json()["progress"] == {"done": 100, "total": 100}

    def test_private_target_is_allowed_with_internal_warning(self, start, poll):
        response = start(ip="192.168.0.10")
        assert response.status_code == 202
        body = response.get_json()
        assert body["ip_class"] == "private" and body["warning"] == "internal_target"
        assert poll(body["job_id"]).get_json()["status"] == "done"

    @pytest.mark.parametrize("confirm", [False, None, "true", "yes", 1, 0, [], {}])
    def test_without_confirm_true_is_400(self, start, probed, confirm):
        response = start(confirm=confirm)
        assert response.status_code == 400
        assert "confirm" in response.get_json()["error"]
        assert probed == []

    def test_missing_confirm_field_is_400(self, call, probed):
        response = call("POST", "/api/scan", json={"ip": "8.8.8.8", "scope": "common"})
        assert response.status_code == 400 and probed == []

    @pytest.mark.parametrize("body", ["[]", '"8.8.8.8"', "null", "{not json"])
    def test_malformed_body_is_400(self, call, probed, body):
        response = call("POST", "/api/scan", data=body, content_type="application/json")
        assert response.status_code == 400 and probed == []

    @pytest.mark.parametrize("ip", ["example.com", "http://8.8.8.8", "8.8.8.8:22", "8.8.8.0/24", "", None, 134744072])
    def test_invalid_ip_is_400(self, start, probed, ip):
        response = start(ip=ip)
        assert response.status_code == 400
        assert "올바른 IP 주소가 아님" in response.get_json()["error"]
        assert probed == []

    @pytest.mark.parametrize("scope", ["all", "ALL", "1-65535", "", None, 7, ["common"]])
    def test_unknown_scope_is_400(self, start, probed, scope):
        response = start(scope=scope)
        assert response.status_code == 400
        assert "스캔 범위" in response.get_json()["error"]
        assert probed == []

    @pytest.mark.parametrize(
        "ip", ["127.0.0.1", "169.254.169.254", "224.0.0.1", "240.0.0.1", "0.0.0.0", "::1", "fe80::1"]
    )
    def test_reserved_targets_are_refused(self, start, probed, ip):
        response = start(ip=ip)
        assert response.status_code == 400
        assert "스캔할 수 없음" in response.get_json()["error"]
        assert probed == []

    def test_surrounding_whitespace_is_trimmed(self, start):
        assert start(ip=" 8.8.8.8\n").get_json()["ip"] == "8.8.8.8"


class TestSecurityChecksApply:
    def test_start_requires_token_origin_host_and_json(self, start, call, probed):
        assert start(token=None).status_code == 403
        assert start(token="wrong").status_code == 403
        assert start(origin="https://evil.example").status_code == 403
        assert start(host="http://evil.example").status_code == 403
        form = call("POST", "/api/scan", data="ip=8.8.8.8&scope=common&confirm=true",
                    content_type="application/x-www-form-urlencoded")
        assert form.status_code == 415
        assert call("GET", "/api/scan").status_code == 405
        assert probed == []

    def test_status_and_cancel_require_token(self, start, call, poll):
        job_id = start().get_json()["job_id"]
        poll(job_id)
        assert call("GET", f"/api/scan/{job_id}", token=None).status_code == 403
        assert call("DELETE", f"/api/scan/{job_id}", token=None).status_code == 403
        assert call("DELETE", f"/api/scan/{job_id}", origin="https://evil.example").status_code == 403


class TestStatusAndCancel:
    def test_unknown_job_is_404(self, call):
        assert call("GET", "/api/scan/does-not-exist").status_code == 404
        assert call("DELETE", "/api/scan/does-not-exist").status_code == 404

    def test_cancel_finished_job_returns_final_state(self, start, call, poll):
        job_id = start().get_json()["job_id"]
        poll(job_id)
        response = call("DELETE", f"/api/scan/{job_id}")
        assert response.status_code == 200 and response.get_json()["status"] == "done"


class TestConcurrencyAndCancel:
    @pytest.fixture()
    def gate(self):
        return Gate(open_ports={22})

    @pytest.fixture()
    def scan_manager(self, gate):
        return ScanManager(probe=gate, max_workers=2, connect_timeout=0.3, on_finish=audit.scan_end)

    def test_second_scan_while_running_is_409(self, start, poll, gate):
        first = start().get_json()
        second = start(ip="1.1.1.1")
        assert second.status_code == 409
        assert second.get_json()["job_id"] == first["job_id"]
        gate.release()
        assert poll(first["job_id"]).get_json()["status"] == "done"
        assert start(ip="1.1.1.1").status_code == 202  # 끝난 뒤에는 다시 받을 수 있다
        gate.release()

    def test_polling_shows_running_then_cancel_stops_it(self, start, call, gate):
        job_id = start().get_json()["job_id"]
        assert gate.started.acquire(timeout=WAIT)
        running = call("GET", f"/api/scan/{job_id}").get_json()
        assert running["status"] == "running" and running["progress"]["total"] == 30

        response = call("DELETE", f"/api/scan/{job_id}")  # 붙잡힌 접속은 그대로 두고 취소만 요청
        assert response.status_code == 200
        gate.release()
        assert wait_until(lambda: call("GET", f"/api/scan/{job_id}").get_json()["status"] == "cancelled")
        final = call("GET", f"/api/scan/{job_id}").get_json()
        assert final["progress"]["done"] < 30
        assert len(gate.calls) <= 4  # 남은 포트는 두드리지 않았다
        assert start().status_code == 202  # 취소된 뒤 새 스캔 가능


class TestAuditLog:
    def test_scan_is_logged_as_active(self, start, poll, log_file):
        job_id = start().get_json()["job_id"]
        poll(job_id)
        assert wait_until(lambda: log_file.exists() and "scan_end" in log_file.read_text(encoding="utf-8"))
        lines = log_file.read_text(encoding="utf-8").splitlines()
        assert f"scan_start ip=8.8.8.8 class=public scope=common ports=30 job={job_id} origin=active active_scan=yes" in lines[0]
        assert f"scan_end ip=8.8.8.8 job={job_id} status=done probed=30/30 open=2 origin=active active_scan=yes" in lines[1]

    def test_refused_requests_are_not_logged(self, start, log_file):
        start(confirm=False)
        start(ip="127.0.0.1")
        start(ip="example.com")
        assert not log_file.exists() or log_file.read_text(encoding="utf-8") == ""


class TestScanThatFinishesBeforeTheReply:
    """스캔이 /api/scan 응답보다 먼저 끝나는 경우를 일부러 만든다 (평소에는 드물게 생기는 순서)."""

    @pytest.fixture()
    def scan_manager(self):
        class FinishesFirst(ScanManager):
            def start(self, *args, **kwargs):
                job = super().start(*args, **kwargs)
                job.thread.join(timeout=WAIT)  # 호출한 쪽으로 돌아가기 전에 스캔이 끝나 있다
                assert not job.thread.is_alive()
                return job

        return FinishesFirst(probe=lambda ip, port, timeout: 1.0 if port == 22 else None, on_finish=audit.scan_end)

    def test_reply_says_running_and_log_keeps_start_before_end(self, start, call, log_file):
        response = start()
        assert response.status_code == 202
        body = response.get_json()
        assert body["status"] == "running" and body["total"] == 30  # 응답은 작업을 만든 시점의 상태다
        final = call("GET", f"/api/scan/{body['job_id']}").get_json()
        assert final["status"] == "done" and [entry["port"] for entry in final["ports"]] == [22]
        lines = log_file.read_text(encoding="utf-8").splitlines()
        assert [line.split()[1] for line in lines] == ["scan_start", "scan_end"]
        assert f"job={body['job_id']}" in lines[0] and f"job={body['job_id']}" in lines[1]


class TestEndToEndWithLocalListeners:
    """API → 스캔 엔진 → 실제 소켓까지 한 번에. 대상은 이 PC의 임시 리스너."""

    @pytest.fixture()
    def local_ports(self):
        sockets = []
        for _ in range(2):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sockets.append(sock)
        closed = []
        for _ in range(3):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                closed.append(sock.getsockname()[1])
        yield [sock.getsockname()[1] for sock in sockets], closed
        for sock in sockets:
            sock.close()

    @pytest.fixture()
    def scan_manager(self, local_ports):
        opened, closed = local_ports
        # 테스트 전용: 루프백을 허용하고 범위를 임시 포트로 바꾼다. 앱 기본값은 루프백 거부.
        return ScanManager(
            scopes={"common": opened + closed}, allow_reserved=True, identify=None, on_finish=audit.scan_end
        )

    def test_real_sockets_through_the_api(self, start, poll, local_ports):
        opened, _ = local_ports
        response = start(ip="127.0.0.1")
        assert response.status_code == 202
        result = poll(response.get_json()["job_id"]).get_json()
        assert result["status"] == "done"
        assert result["progress"] == {"done": 5, "total": 5}
        assert [entry["port"] for entry in result["ports"]] == sorted(opened)


def test_default_app_refuses_loopback():
    """앱이 스스로 만드는 관리자는 루프백을 받지 않는다 (테스트 전용 플래그가 꺼져 있음)."""
    from app import create_app
    from conftest import BASE_URL, TEST_PORT, TEST_TOKEN
    import config

    client = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file="/dev/null", use_cache=False).test_client()
    response = client.post(
        "/api/scan",
        base_url=BASE_URL,
        headers={config.TOKEN_HEADER: TEST_TOKEN},
        json={"ip": "127.0.0.1", "scope": "common", "confirm": True},
    )
    assert response.status_code == 400
