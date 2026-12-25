"""`python app.py` 를 실제로 띄워서 확인하는 테스트 (스펙 6장 1항 + 전체 흐름)."""
import http.client
import os
import re
import socket
import subprocess
import sys
import time

import pytest

from conftest import ROOT, WAIT

STARTUP_TIMEOUT = 60  # 평소에는 1초 안팎. PC가 바쁠 때를 위한 상한이다.


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def lan_ip():
    """이 PC의 LAN 주소. UDP 소켓의 connect는 패킷을 보내지 않고 경로만 고른다."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            address = sock.getsockname()[0]
    except OSError:
        return None
    return None if address.startswith("127.") or address == "0.0.0.0" else address


def request(port, method, path, headers=None, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8")
    finally:
        connection.close()


def _launch(port, output):
    """app.py 를 띄우고 접속을 받을 때까지 기다린다. 뜨면 프로세스, 바로 죽으면 None."""
    env = dict(os.environ, IPSCOPE_PORT=str(port), PYTHONUNBUFFERED="1")
    # 출력은 파이프가 아니라 파일로 받는다. 읽지 않는 파이프는 가득 차면 서버를 멈춰 세운다.
    process = subprocess.Popen(
        [sys.executable, "app.py"], cwd=str(ROOT), env=env, stdout=output, stderr=subprocess.STDOUT
    )
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return None
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return process
        except OSError:
            time.sleep(0.05)
    process.kill()
    process.wait()
    pytest.fail(f"{STARTUP_TIMEOUT}초 안에 서버가 뜨지 않음")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    log = tmp_path_factory.mktemp("live") / "server.out"
    # free_port() 가 고른 번호는 서버가 bind 하기 전에 다른 프로그램이 가져갈 수 있다.
    # 그 경우(서버가 "주소 사용 중"으로 바로 종료)에만 다른 번호로 다시 띄운다.
    for attempt in range(3):
        port = free_port()
        with open(log, "w", encoding="utf-8") as output:
            process = _launch(port, output)
        if process is not None:
            break
        text = log.read_text(encoding="utf-8", errors="replace")
        if "Address already in use" not in text:
            pytest.fail("app.py 가 바로 종료됨:\n" + text)
    else:
        pytest.fail("빈 포트를 세 번 골랐지만 모두 사용 중이라 서버를 띄우지 못함")
    yield port, process
    process.terminate()
    try:
        process.wait(timeout=WAIT)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def test_server_starts_and_serves_ui(server):
    port, _ = server
    status, headers, body = request(port, "GET", "/")
    assert status == 200
    assert "<title>IPScope</title>" in body
    assert "default-src 'self'" in headers["Content-Security-Policy"]


def test_token_flow_end_to_end(server):
    port, _ = server
    _, _, page = request(port, "GET", "/")
    token = re.search(r'<meta name="ipscope-token" content="([^"]+)">', page).group(1)
    assert len(token) >= 43

    assert request(port, "GET", "/api/config")[0] == 403
    assert request(port, "GET", "/api/config", {"X-IPScope-Token": "wrong"})[0] == 403
    status, _, body = request(port, "GET", "/api/config", {"X-IPScope-Token": token})
    assert status == 200 and '"ok":true' in body.replace(" ", "")

    good = {"X-IPScope-Token": token}
    assert request(port, "GET", "/api/config", dict(good, Host="evil.example"))[0] == 403
    assert request(port, "GET", "/api/config", dict(good, Origin="https://evil.example"))[0] == 403
    status, _, _ = request(
        port, "POST", "/api/source/x", dict(good, **{"Content-Type": "text/plain"}), body="x"
    )
    assert status == 415


def test_listens_on_loopback_only(server):
    port, _ = server
    address = lan_ip()
    if address is None:
        pytest.skip("LAN 주소가 없어 외부 인터페이스 접속 시험을 건너뜀")
    with pytest.raises(OSError):
        socket.create_connection((address, port), timeout=2).close()


def test_listening_socket_address(server):
    port, process = server
    result = subprocess.run(
        ["lsof", "-nP", "-a", "-p", str(process.pid), "-iTCP", "-sTCP:LISTEN"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0 or not result.stdout.strip():
        pytest.skip("lsof 로 리슨 소켓을 읽을 수 없음")
    listening = [line.split()[-2] for line in result.stdout.splitlines()[1:]]
    assert listening == [f"127.0.0.1:{port}"]


def test_werkzeug_debugger_is_not_exposed(server):
    port, _ = server
    status, _, body = request(port, "GET", "/console")
    assert status == 404
    assert "debugger" not in body.lower()
    status, _, _ = request(port, "GET", "/?__debugger__=yes&cmd=resource&f=debugger.js")
    assert status == 200  # 디버거 자원이 아니라 평범한 index 응답이어야 한다
