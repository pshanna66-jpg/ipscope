"""배너/서비스 식별, TLS 인증서 수집, SSH 호스트 키 수집 테스트 (스펙 4.2.2~4.2.5).

대상은 모두 이 PC의 127.0.0.1 에 잠깐 띄운 임시 서버다:
자체 서명 TLS 서버, CA 서명 TLS 서버, 평문 HTTP/FTP 서버, paramiko SSH 서버.
"""
import base64
import datetime as dt
import hashlib
import ipaddress
import shutil
import socket
import ssl
import subprocess
import threading
import time
import unicodedata

import paramiko
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import audit
import config
from scanner import banner, sshkey, tlscert
from scanner.portscan import ScanManager
from conftest import WAIT, wait_until
from test_portscan import wait_finished

SERIAL = 0xD9B801F2DFCA7984
NOT_BEFORE = dt.datetime(2025, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
NOT_AFTER = dt.datetime(2035, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)


# ── 인증서 만들기 ────────────────────────────────────────────────────
def name(cn, org=None, validate=True):
    # validate=False: 규격을 어긴 값(너무 긴 이름 등)을 일부러 넣을 때 쓴다.
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, cn, _validate=validate)]
    if org:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org, _validate=validate))
    return x509.Name(attributes)


def make_cert(subject, key, issuer=None, issuer_key=None, serial=SERIAL, san=None, ca=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer or subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return builder.sign(issuer_key or key, hashes.SHA256())


class CertFiles:
    def __init__(self, directory, label, cert, key):
        self.cert = cert
        self.der = cert.public_bytes(serialization.Encoding.DER)
        self.cert_path = directory / f"{label}.pem"
        self.key_path = directory / f"{label}.key"
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )

    def server_context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert_path), str(self.key_path))
        return context


@pytest.fixture(scope="module")
def self_signed(tmp_path_factory):
    """스펙 13.1 예시를 닮은 자체 서명 인증서."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(
        name("cdn-static-assets.net", "Cloud Services"),
        key,
        san=[
            x509.DNSName("cdn-static-assets.net"),
            x509.DNSName("*.CDN-Static-Assets.net"),
            x509.IPAddress(ipaddress.ip_address("10.0.0.1")),
        ],
        ca=True,
    )
    return CertFiles(tmp_path_factory.mktemp("certs"), "selfsigned", cert, key)


@pytest.fixture(scope="module")
def ca_signed(tmp_path_factory):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(
        name("leaf.example.org", "Leaf Org"),
        leaf_key,
        issuer=name("Example Issuing CA", "Example Trust"),
        issuer_key=ca_key,
        serial=0x123,
        ca=False,
    )
    return CertFiles(tmp_path_factory.mktemp("certs"), "leaf", cert, leaf_key)


# ── 임시 서버 ────────────────────────────────────────────────────────
class LocalServer:
    """127.0.0.1 의 임시 TCP 서버. 접속마다 handler(conn) 을 스레드에서 돌린다."""

    def __init__(self, handler, ssl_context=None):
        self.handler = handler
        self.ssl_context = ssl_context
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        # 다른 스레드가 소켓을 닫아도 막혀 있는 accept() 가 깨어난다는 보장이 없다(macOS).
        # 짧은 타임아웃으로 돌면서 닫으라는 신호를 직접 확인한다.
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self._closing = threading.Event()
        self._workers = []
        self._acceptor = threading.Thread(target=self._accept_loop, daemon=True)
        self._acceptor.start()

    def _accept_loop(self):
        while not self._closing.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            worker = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            self._workers.append(worker)
            worker.start()

    def _serve(self, conn):
        try:
            conn.settimeout(WAIT)
            if self.ssl_context is not None:
                conn = self.ssl_context.wrap_socket(conn, server_side=True)
            self.handler(conn)
        except Exception:
            pass  # 포트 확인용 접속, 평문으로 들어온 접속 등
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        """리스너를 닫고, 접속을 처리하던 스레드가 모두 끝난 것을 확인한다."""
        self._closing.set()
        self._acceptor.join(timeout=WAIT)
        self.sock.close()
        deadline = time.monotonic() + WAIT
        for worker in self._workers:
            worker.join(timeout=max(0.0, deadline - time.monotonic()))
        assert not self._acceptor.is_alive() and not any(worker.is_alive() for worker in self._workers)


def http_handler(status="404 Not Found", server="nginx", requests=None):
    def handle(conn):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(2048)
            if not chunk:
                return
            data += chunk
        if requests is not None:
            requests.append(data.decode("latin-1"))
        conn.sendall(f"HTTP/1.1 {status}\r\nServer: {server}\r\nContent-Length: 0\r\n\r\n".encode())

    return handle


def greeting_handler(data):
    def handle(conn):
        conn.sendall(data)
        conn.recv(1024)  # 상대가 끊거나 말할 때까지 기다린다

    return handle


def silent_handler(conn):
    while conn.recv(1024):
        pass


@pytest.fixture()
def serve():
    servers = []

    def _serve(handler, ssl_context=None):
        server = LocalServer(handler, ssl_context)
        servers.append(server)
        return server.port

    yield _serve
    for server in servers:
        server.close()


@pytest.fixture(autouse=True)
def fast_timeouts(monkeypatch, request):
    """테스트가 빨리 끝나도록 '서버가 먼저 말하기를 기다리는 시간'만 줄인다.

    먼저 말하지 않는 서버(HTTP, 조용한 서버)는 이 시간을 꼬박 기다린 뒤에야 다음 단계로 넘어가므로
    0.3초로 줄인다. 반대로 서버가 먼저 보내는 인사말을 받아야 하는 테스트는, PC가 바쁠 때 임시 서버의
    인사말이 0.3초 안에 못 올 수 있으므로 줄이지 않는다(인사말이 오면 바로 진행하니 느려지지 않는다).
    그런 테스트에는 @greeting_server 를 붙인다.
    """
    if request.node.get_closest_marker("greeting_server") is None:
        monkeypatch.setattr(config, "SCAN_BANNER_RECV_TIMEOUT", 0.3)
    else:
        assert config.SCAN_BANNER_RECV_TIMEOUT == 2.0  # 스펙 4.2.2 의 기본값 그대로


greeting_server = pytest.mark.greeting_server


def as_tls_port(monkeypatch, port, service=None):
    monkeypatch.setattr(config, "SCAN_TLS_PORTS", frozenset({port}))
    monkeypatch.setattr(config, "SCAN_TLS_SERVICE_NAMES", {port: service} if service else {})


def no_control_chars(text):
    return not any(unicodedata.category(ch).startswith("C") for ch in text)


# ── 4.2.3 인증서 파싱 ────────────────────────────────────────────────
class TestCertificateParsing:
    def test_self_signed_fields_are_exact(self, self_signed):
        info = tlscert.parse_der(self_signed.der)
        assert info == {
            "sha256": hashlib.sha256(self_signed.der).hexdigest(),
            "sha1": hashlib.sha1(self_signed.der).hexdigest(),
            "serial": "d9b801f2dfca7984",
            "subject_cn": "cdn-static-assets.net",
            "issuer_cn": "cdn-static-assets.net",
            "subject": "O=Cloud Services,CN=cdn-static-assets.net",
            "issuer": "O=Cloud Services,CN=cdn-static-assets.net",
            "not_before": "2025-01-02T03:04:05Z",
            "not_after": "2035-01-02T03:04:05Z",
            "san": ["cdn-static-assets.net", "*.CDN-Static-Assets.net", "10.0.0.1"],
            "self_signed": True,
            "is_ca": True,
        }
        assert len(info["sha256"]) == 64 and len(info["sha1"]) == 40
        assert info["sha256"] == info["sha256"].lower()

    def test_fields_match_openssl_cli(self, self_signed):
        """다른 구현(openssl 명령)으로 같은 값을 뽑아 대조한다."""
        if not shutil.which("openssl"):
            pytest.skip("openssl 명령이 없음")

        def openssl(*flags):
            command = ["openssl", "x509", "-in", str(self_signed.cert_path), "-noout", *flags]
            return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()

        info = tlscert.parse_der(self_signed.der)
        sha256 = openssl("-fingerprint", "-sha256").split("=", 1)[1]
        sha1 = openssl("-fingerprint", "-sha1").split("=", 1)[1]
        assert info["sha256"] == sha256.replace(":", "").lower()
        assert info["sha1"] == sha1.replace(":", "").lower()
        assert info["serial"] == openssl("-serial").split("=", 1)[1].lower()
        dates = dict(line.split("=", 1) for line in openssl("-dates").splitlines())
        parse = lambda text: dt.datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").strftime("%Y-%m-%dT%H:%M:%SZ")
        assert info["not_before"] == parse(dates["notBefore"])
        assert info["not_after"] == parse(dates["notAfter"])
        subject = openssl("-subject")
        assert "cdn-static-assets.net" in subject and "Cloud Services" in subject

    def test_ca_signed_leaf(self, ca_signed):
        info = tlscert.parse_der(ca_signed.der)
        assert info["self_signed"] is False
        assert info["is_ca"] is False
        assert info["subject_cn"] == "leaf.example.org"
        assert info["issuer_cn"] == "Example Issuing CA"
        assert info["issuer"] == "O=Example Trust,CN=Example Issuing CA"
        assert info["serial"] == "0123"  # 홀수 자리 hex 는 앞에 0 을 붙인다
        assert info["san"] == []

    def test_no_extensions(self):
        key = ec.generate_private_key(ec.SECP256R1())
        info = tlscert.parse_der(make_cert(name("bare"), key, serial=1).public_bytes(serialization.Encoding.DER))
        assert info["san"] == [] and info["is_ca"] is False and info["self_signed"] is True
        assert info["serial"] == "01"

    def test_hostile_strings_are_cleaned(self):
        key = ec.generate_private_key(ec.SECP256R1())
        hostile = name("evil\x1b[31m\r\n<script>alert(1)</script>" + "A" * 400, "x\x00y", validate=False)
        cert = make_cert(hostile, key)
        info = tlscert.parse_der(cert.public_bytes(serialization.Encoding.DER))
        for field in ("subject_cn", "issuer_cn", "subject", "issuer"):
            assert no_control_chars(info[field])
        assert len(info["subject_cn"]) <= 256 and len(info["subject"]) <= 512
        assert "<script>" in info["subject_cn"]  # 글자는 그대로 둔다. 화면에서 textContent 로 넣는다

    def test_garbage_der_still_yields_hashes(self):
        der = b"\x30\x82 this is not a certificate"
        info = tlscert.parse_der(der)
        assert info["sha256"] == hashlib.sha256(der).hexdigest()
        assert info["parse_error"] is True and info["serial"] is None and info["san"] == []

    def test_scan_context_is_unverified_and_scan_only(self):
        from conftest import ROOT

        context = tlscert.scan_context()
        assert context.verify_mode == ssl.CERT_NONE and context.check_hostname is False
        # 외부 API 호출 쪽에는 검증을 끄는 코드가 없어야 한다.
        for path in (ROOT / "sources").glob("*.py"):
            source = path.read_text(encoding="utf-8")
            assert "scan_context" not in source and "verify=False" not in source and "CERT_NONE" not in source


# ── 4.2.2 + 4.2.3 로컬 자체 서명 TLS 서버 ────────────────────────────
class TestSelfSignedTlsServer:
    def expected_tls(self, files):
        expected = tlscert.parse_der(files.der)
        return expected

    def test_known_tls_port_handshake_first(self, serve, self_signed, monkeypatch):
        requests = []
        port = serve(http_handler(requests=requests), self_signed.server_context())
        as_tls_port(monkeypatch, port)

        result = banner.identify("127.0.0.1", port)

        assert list(result) == ["service", "banner", "tls", "ssh"]
        assert result["service"] == "https"
        assert result["banner"] == "HTTP/1.1 404 Not Found | Server: nginx"
        assert result["ssh"] is None
        tls = dict(result["tls"])
        assert tls.pop("version").startswith("TLSv1")
        assert tls == self.expected_tls(self_signed)
        assert tls["sha256"] == hashlib.sha256(self_signed.der).hexdigest()
        assert tls["serial"] == "d9b801f2dfca7984"
        assert tls["subject_cn"] == "cdn-static-assets.net" and tls["self_signed"] is True
        assert tls["not_before"] == "2025-01-02T03:04:05Z" and tls["not_after"] == "2035-01-02T03:04:05Z"

        # HTTP 요청은 그 TLS 소켓 위에서, 스펙에 적힌 형식 그대로 나갔다.
        assert len(requests) == 1
        assert requests[0] == (
            f"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: {config.SCAN_USER_AGENT}\r\n"
            "Connection: close\r\n\r\n"
        )

    def test_tls_on_unlisted_port_is_still_found(self, serve, self_signed):
        """포트 번호가 아니라 시도 결과로 판단한다: 목록에 없는 포트의 TLS 도 잡는다."""
        port = serve(http_handler(status="200 OK", server="Apache"), self_signed.server_context())
        assert port not in config.SCAN_TLS_PORTS
        result = banner.identify("127.0.0.1", port)
        assert result["service"] == "https"
        assert result["banner"] == "HTTP/1.1 200 OK | Server: Apache"
        assert result["tls"]["sha256"] == hashlib.sha256(self_signed.der).hexdigest()
        assert result["tls"]["self_signed"] is True

    def test_ca_signed_server(self, serve, ca_signed, monkeypatch):
        port = serve(http_handler(), ca_signed.server_context())
        as_tls_port(monkeypatch, port)
        tls = banner.identify("127.0.0.1", port)["tls"]
        assert tls["self_signed"] is False and tls["is_ca"] is False
        assert tls["issuer_cn"] == "Example Issuing CA" and tls["subject_cn"] == "leaf.example.org"
        assert tls["sha1"] == hashlib.sha1(ca_signed.der).hexdigest()

    def test_tls_without_http_uses_port_service_name(self, serve, self_signed, monkeypatch):
        port = serve(greeting_handler(b"* OK IMAP4rev1 ready\r\n"), self_signed.server_context())
        as_tls_port(monkeypatch, port, service="imaps")
        result = banner.identify("127.0.0.1", port)
        assert result["service"] == "imaps"
        assert result["banner"] == "* OK IMAP4rev1 ready"
        assert result["tls"]["serial"] == "d9b801f2dfca7984"

    def test_tls_server_that_says_nothing(self, serve, self_signed, monkeypatch):
        port = serve(silent_handler, self_signed.server_context())
        as_tls_port(monkeypatch, port)
        result = banner.identify("127.0.0.1", port)
        assert result["service"] == "tls" and result["banner"] is None
        assert result["tls"]["sha256"] == hashlib.sha256(self_signed.der).hexdigest()

    @greeting_server
    def test_plain_server_on_tls_port_falls_back_to_banner(self, serve, monkeypatch):
        port = serve(greeting_handler(b"220 mail.example ESMTP Postfix\r\n"))
        as_tls_port(monkeypatch, port)
        result = banner.identify("127.0.0.1", port)
        assert result["tls"] is None
        assert result["service"] == "smtp" and result["banner"] == "220 mail.example ESMTP Postfix"

    def test_connect_returns_none_for_non_tls(self, serve):
        port = serve(greeting_handler(b"220 FTP ready\r\n"))
        assert tlscert.connect("127.0.0.1", port, 2.0) is None


# ── 4.2.2 평문 배너·HTTP ─────────────────────────────────────────────
class TestPlainServices:
    @pytest.mark.parametrize(
        "greeting, service, text",
        [
            (b"220 ProFTPD Server (FTP) ready\r\n", "ftp", "220 ProFTPD Server (FTP) ready"),
            (b"220 mx.example ESMTP\r\n", "smtp", "220 mx.example ESMTP"),
            (b"+OK Dovecot ready.\r\n", "pop3", "+OK Dovecot ready."),
            (b"* OK [CAPABILITY IMAP4rev1] ready\r\n", "imap", "* OK [CAPABILITY IMAP4rev1] ready"),
            (b"RFB 003.008\n", "vnc", "RFB 003.008"),
            (b"hello from an unknown service\n", None, "hello from an unknown service"),
        ],
    )
    @greeting_server
    def test_server_speaks_first(self, serve, greeting, service, text):
        result = banner.identify("127.0.0.1", serve(greeting_handler(greeting)))
        assert result == {"service": service, "banner": text, "tls": None, "ssh": None}

    def test_plain_http(self, serve):
        requests = []
        port = serve(http_handler(status="200 OK", server="Apache/2.4.57 (Debian)", requests=requests))
        result = banner.identify("127.0.0.1", port)
        assert result == {
            "service": "http",
            "banner": "HTTP/1.1 200 OK | Server: Apache/2.4.57 (Debian)",
            "tls": None,
            "ssh": None,
        }
        assert requests[0].startswith("HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n")

    def test_http_without_server_header(self, serve):
        def handle(conn):
            conn.recv(2048)
            conn.sendall(b"HTTP/1.0 302 Found\r\nLocation: /login\r\n\r\n")

        assert banner.identify("127.0.0.1", serve(handle))["banner"] == "HTTP/1.0 302 Found"

    def test_plain_http_400_without_tls_stays_http(self, serve):
        result = banner.identify("127.0.0.1", serve(http_handler(status="400 Bad Request", server="nginx")))
        assert result["service"] == "http" and result["tls"] is None
        assert result["banner"] == "HTTP/1.1 400 Bad Request | Server: nginx"

    @greeting_server
    def test_fake_ssh_banner_without_real_ssh(self, serve):
        result = banner.identify("127.0.0.1", serve(greeting_handler(b"SSH-2.0-NotReallySsh\r\n")))
        assert result["service"] == "ssh" and result["banner"] == "SSH-2.0-NotReallySsh"
        assert result["ssh"] is None  # 키 교환이 안 되면 지문만 생략

    @greeting_server
    def test_hostile_banner_is_cleaned_and_capped(self, serve):
        payload = b"\x1b[2J\x00<script>alert(1)</script>\x07\r\n\tEVIL\x7f " + b"B" * 2000
        result = banner.identify("127.0.0.1", serve(greeting_handler(payload)))
        text = result["banner"]
        assert no_control_chars(text) and len(text.encode("utf-8")) <= 512
        assert text.startswith("[2J <script>alert(1)</script> EVIL B")

    def test_silent_server_respects_total_time_limit(self, serve, monkeypatch):
        monkeypatch.setattr(config, "SCAN_PORT_DETAIL_TIMEOUT", 1.0)
        # 상한을 지키지 않으면 조용한 서버 하나에 최소 0.3 + 2.5초(HTTP 응답 대기)가 걸린다. 이 최소 시간은
        # 대기 시간이라 PC 사정과 무관하다. 반대로 상한을 지켜도 PC가 바쁘면 측정값은 늘어날 수 있으므로,
        # 기준(2초)은 그대로 두고 최대 세 번 재서 한 번이라도 기준 안에 들어오는지 본다.
        port = serve(silent_handler)
        elapsed = []
        for _ in range(3):
            started = time.monotonic()
            result = banner.identify("127.0.0.1", port)
            elapsed.append(time.monotonic() - started)
            assert result == {"service": None, "banner": None, "tls": None, "ssh": None}
            if elapsed[-1] < 2.0:
                break
        assert min(elapsed) < 2.0, elapsed

    def test_default_limits_match_spec(self):
        # fast_timeouts 가 바꾸지 않은 값들
        assert config.SCAN_PORT_DETAIL_TIMEOUT == 5.0
        assert config.SCAN_BANNER_MAX_BYTES == 512
        assert {443, 8443, 993, 995, 465, 636} <= config.SCAN_TLS_PORTS

    def test_closed_port(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        assert banner.identify("127.0.0.1", port) == {"service": None, "banner": None, "tls": None, "ssh": None}


# ── 4.2.4 SSH 호스트 키 ──────────────────────────────────────────────
class _CountingServer(paramiko.ServerInterface):
    def __init__(self):
        self.auth_attempts = 0

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_none(self, username):
        self.auth_attempts += 1
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.auth_attempts += 1
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.auth_attempts += 1
        return paramiko.AUTH_FAILED


@pytest.fixture(scope="module")
def host_key():
    return paramiko.ECDSAKey.generate()


@pytest.fixture()
def ssh_server(serve, host_key):
    interface = _CountingServer()

    def handle(conn):
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        try:
            transport.start_server(server=interface)
            # 정해진 시간만 열어 두면 PC가 바쁠 때 클라이언트가 키를 받기 전에 닫힐 수 있다.
            # 클라이언트가 먼저 끊을 때까지 기다린다.
            wait_until(lambda: not transport.is_active())
        finally:
            transport.close()

    return serve(handle), interface


@greeting_server
class TestSshHostKey:
    def test_fingerprints_match_the_server_key(self, ssh_server, host_key):
        port, interface = ssh_server
        result = banner.identify("127.0.0.1", port)

        blob = host_key.asbytes()
        md5 = hashlib.md5(blob).hexdigest()
        assert result["service"] == "ssh" and result["banner"].startswith("SSH-2.0-")
        assert result["tls"] is None
        assert result["ssh"] == {
            "key_type": "ecdsa-sha2-nistp256",
            "fingerprint_md5": ":".join(md5[i : i + 2] for i in range(0, 32, 2)),
            "fingerprint_sha256": base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
        }
        assert interface.auth_attempts == 0  # 인증은 시도하지 않는다

    def test_md5_fingerprint_matches_ssh_keyscan(self, ssh_server):
        if not shutil.which("ssh-keyscan"):
            pytest.skip("ssh-keyscan 명령이 없음")
        port, _ = ssh_server
        ours = sshkey.collect("127.0.0.1", port, 5.0)
        scan = subprocess.run(
            ["ssh-keyscan", "-T", "5", "-t", "ecdsa", "-p", str(port), "127.0.0.1"],
            capture_output=True, text=True,
        )
        lines = [line for line in scan.stdout.splitlines() if line and not line.startswith("#")]
        if not lines:
            pytest.skip("ssh-keyscan 이 테스트 서버에서 키를 받지 못함")
        _, key_type, key_b64 = lines[0].split()[:3]
        md5 = hashlib.md5(base64.b64decode(key_b64)).hexdigest()
        assert ours["key_type"] == key_type
        assert ours["fingerprint_md5"] == ":".join(md5[i : i + 2] for i in range(0, 32, 2))

    def test_without_paramiko_banner_is_kept_and_fingerprint_skipped(self, ssh_server, monkeypatch):
        monkeypatch.setattr(sshkey, "paramiko", None)
        result = banner.identify("127.0.0.1", ssh_server[0])
        assert result["service"] == "ssh" and result["banner"].startswith("SSH-2.0-")
        assert result["ssh"] is None

    def test_collect_handles_unreachable_and_non_ssh(self, serve):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            closed = sock.getsockname()[1]
        assert sshkey.collect("127.0.0.1", closed, 1.0) is None
        assert sshkey.collect("127.0.0.1", serve(greeting_handler(b"220 not ssh\r\n")), 1.0) is None

    def test_fingerprint_format(self):
        result = sshkey.fingerprints(b"abc")
        assert result["fingerprint_md5"] == "90:01:50:98:3c:d2:4f:b0:d6:96:3f:7d:28:e1:7f:72"
        assert result["fingerprint_sha256"] == "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"


# ── 13.2 지표 ────────────────────────────────────────────────────────
class TestIndicators:
    def test_spec_example_values_are_normalized(self):
        entry = {
            "tls": {
                "sha256": "AB:CD:EF:01",
                "serial": "D9:B8:01:F2:DF:CA:79:84",
                "subject": "CN=cdn-static-assets.net, O=Cloud Services",
                "issuer": "CN=cdn-static-assets.net, O=Cloud Services",
                "san": ["CDN-Static-Assets.net.", "10.0.0.1", "cdn-static-assets.net"],
            },
            "ssh": {"fingerprint_md5": "84:26:A8:2B:02:F0"},
        }
        assert banner.port_indicators(entry) == [
            {"type": "cert_sha256", "value": "abcdef01"},
            {"type": "cert_serial", "value": "d9b801f2dfca7984"},
            {"type": "cert_subject", "value": "CN=cdn-static-assets.net, O=Cloud Services"},
            {"type": "cert_issuer", "value": "CN=cdn-static-assets.net, O=Cloud Services"},
            {"type": "cert_san", "value": "cdn-static-assets.net"},
            {"type": "ssh_hostkey", "value": "8426a82b02f0"},
        ]

    def test_port_without_details_has_no_indicators(self):
        assert banner.port_indicators({"port": 80, "tls": None, "ssh": None}) == []


# ── 4.2.5 스캔 작업 결과에 붙이기 ────────────────────────────────────
class TestScanIntegration:
    @greeting_server
    def test_scan_result_carries_details_and_indicators(self, serve, self_signed, ssh_server, host_key):
        tls_port = serve(http_handler(), self_signed.server_context())
        http_port = serve(http_handler(status="200 OK", server="Apache"))
        ssh_port = ssh_server[0]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            closed = sock.getsockname()[1]

        manager = ScanManager(scopes={"local": [tls_port, http_port, ssh_port, closed]}, allow_reserved=True)
        result = wait_finished(manager.start("127.0.0.1", "local"))

        assert result["status"] == "done" and result["progress"] == {"done": 4, "total": 4}
        assert result["origin"] == "active"
        ports = {entry["port"]: entry for entry in result["ports"]}
        assert set(ports) == {tls_port, http_port, ssh_port}
        for entry in ports.values():
            assert list(entry) == ["port", "service", "latency_ms", "banner", "tls", "ssh"]  # 스펙 4.2.5

        assert ports[tls_port]["service"] == "https"
        assert ports[tls_port]["banner"] == "HTTP/1.1 404 Not Found | Server: nginx"
        assert ports[tls_port]["tls"]["serial"] == "d9b801f2dfca7984"
        assert ports[tls_port]["tls"]["self_signed"] is True and ports[tls_port]["tls"]["is_ca"] is True
        assert ports[tls_port]["ssh"] is None
        assert ports[http_port]["service"] == "http" and ports[http_port]["tls"] is None
        assert ports[ssh_port]["service"] == "ssh"
        assert ports[ssh_port]["ssh"]["key_type"] == "ecdsa-sha2-nistp256"

        # 포트 번호 순서로 모이므로 순서는 임시 포트 번호에 따라 달라진다. 내용만 비교한다.
        subject = "O=Cloud Services,CN=cdn-static-assets.net"
        expected = [
            {"type": "cert_sha256", "value": hashlib.sha256(self_signed.der).hexdigest()},
            {"type": "cert_serial", "value": "d9b801f2dfca7984"},
            {"type": "cert_subject", "value": subject},
            {"type": "cert_issuer", "value": subject},
            {"type": "cert_san", "value": "cdn-static-assets.net"},
            {"type": "cert_san", "value": "*.cdn-static-assets.net"},
            {"type": "ssh_hostkey", "value": hashlib.md5(host_key.asbytes()).hexdigest()},
        ]
        key = lambda item: (item["type"], item["value"])
        assert sorted(result["indicators"], key=key) == sorted(expected, key=key)

    def test_open_port_is_visible_before_its_details_arrive(self):
        release = threading.Event()

        def identify(ip, port):
            release.wait(timeout=WAIT)
            return {"service": "http", "banner": "HTTP/1.1 200 OK", "tls": None, "ssh": None}

        manager = ScanManager(scopes={"t": [80]}, probe=lambda ip, port, timeout: 3.0, identify=identify)
        job = manager.start("8.8.8.8", "t")
        assert wait_until(lambda: len(job.snapshot()["ports"]) == 1)
        early = job.snapshot()
        assert early["status"] == "running" and early["progress"]["done"] == 0
        assert early["ports"][0] == {"port": 80, "service": None, "latency_ms": 3.0, "banner": None, "tls": None, "ssh": None}

        release.set()
        final = wait_finished(job)
        assert final["ports"][0]["banner"] == "HTTP/1.1 200 OK" and final["ports"][0]["service"] == "http"
        assert final["progress"] == {"done": 1, "total": 1}

    def test_identify_crash_does_not_kill_the_scan(self):
        def boom(ip, port):
            raise RuntimeError("bad server")

        manager = ScanManager(scopes={"t": [80, 81]}, probe=lambda ip, port, timeout: 1.0, identify=boom)
        result = wait_finished(manager.start("8.8.8.8", "t"))
        assert result["status"] == "done" and len(result["ports"]) == 2
        assert all(entry["banner"] is None for entry in result["ports"])

    def test_cancel_skips_detail_collection(self):
        gate = threading.Event()
        identified = []

        def probe(ip, port, timeout):
            gate.wait(timeout=WAIT)
            return 1.0

        manager = ScanManager(
            scopes={"t": [80]}, probe=probe, identify=lambda ip, port: identified.append(port), connect_timeout=0.2
        )
        job = manager.start("8.8.8.8", "t")
        canceller = threading.Thread(target=manager.cancel, args=(job.id,))
        canceller.start()
        assert wait_until(job.cancel_event.is_set)
        assert job.snapshot()["cancel_requested"] is True
        gate.set()
        canceller.join(timeout=WAIT)
        assert not canceller.is_alive()
        wait_finished(job)
        assert identified == []

    def test_fake_probe_never_triggers_real_detail_collection(self):
        assert ScanManager(probe=lambda ip, port, timeout: 1.0)._identify is None
        assert ScanManager()._identify is banner.identify


class TestApiEndToEnd:
    """API → 스캔 → 실제 TLS 서버 → 인증서 필드까지."""

    @pytest.fixture()
    def tls_port(self, serve, self_signed):
        return serve(http_handler(), self_signed.server_context())

    @pytest.fixture()
    def scan_manager(self, tls_port):
        return ScanManager(scopes={"common": [tls_port]}, allow_reserved=True, on_finish=audit.scan_end)

    def test_certificate_fields_through_the_api(self, call, tls_port, self_signed):
        response = call("POST", "/api/scan", json={"ip": "127.0.0.1", "scope": "common", "confirm": True})
        assert response.status_code == 202
        job_id = response.get_json()["job_id"]
        assert wait_until(lambda: call("GET", f"/api/scan/{job_id}").get_json()["status"] == "done")

        body = call("GET", f"/api/scan/{job_id}").get_json()
        (entry,) = body["ports"]
        assert entry["port"] == tls_port and entry["service"] == "https"
        assert entry["banner"] == "HTTP/1.1 404 Not Found | Server: nginx"
        tls = entry["tls"]
        assert tls["sha256"] == hashlib.sha256(self_signed.der).hexdigest()
        assert tls["sha1"] == hashlib.sha1(self_signed.der).hexdigest()
        assert tls["serial"] == "d9b801f2dfca7984"
        assert tls["subject_cn"] == tls["issuer_cn"] == "cdn-static-assets.net"
        assert tls["not_before"] == "2025-01-02T03:04:05Z" and tls["not_after"] == "2035-01-02T03:04:05Z"
        assert tls["self_signed"] is True and tls["is_ca"] is True
        assert tls["san"] == ["cdn-static-assets.net", "*.CDN-Static-Assets.net", "10.0.0.1"]
        assert {"type": "cert_serial", "value": "d9b801f2dfca7984"} in body["indicators"]
        assert {"type": "cert_sha256", "value": tls["sha256"]} in body["indicators"]


# ── TLS 버전: TLS 1.3 전용 서버와 오래된 서버 (Python 3.12 + OpenSSL 3 기준) ──
class TestTlsVersions:
    def _context(self, files, minimum=None, maximum=None, legacy=False):
        context = files.server_context()
        try:
            if legacy:
                context.set_ciphers("ALL:@SECLEVEL=0")
            if minimum is not None:
                context.minimum_version = minimum
            if maximum is not None:
                context.maximum_version = maximum
        except (ValueError, ssl.SSLError) as error:
            pytest.skip(f"이 TLS 라이브러리로는 시험용 서버를 만들 수 없음: {error}")
        return context

    @pytest.mark.skipif(not ssl.HAS_TLSv1_3, reason="이 Python 은 TLS 1.3 을 지원하지 않음 (Python 3.12 이상에서 실행)")
    def test_certificate_of_a_tls13_only_server_is_read(self, serve, self_signed):
        port = serve(silent_handler, self._context(self_signed, minimum=ssl.TLSVersion.TLSv1_3))
        connected = tlscert.connect("127.0.0.1", port, 5)
        assert connected is not None, "TLS 1.3 전용 서버의 인증서를 읽지 못함"
        tls, info = connected
        tls.close()
        assert info["version"] == "TLSv1.3"
        assert info["sha256"] == hashlib.sha256(self_signed.der).hexdigest()

    @pytest.mark.skipif(not ssl.HAS_TLSv1_3, reason="OpenSSL 3 에서의 완화 설정을 확인하는 테스트")
    def test_relaxed_settings_are_really_applied_on_openssl3(self):
        context = tlscert.scan_context()
        assert context.minimum_version == ssl.TLSVersion.TLSv1
        assert context.security_level == 0  # "ALL:@SECLEVEL=0" 이 적용됐다
        assert context.options & getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)

    @pytest.mark.skipif(not ssl.HAS_TLSv1_3, reason="OpenSSL 3 에서의 완화 설정을 확인하는 테스트")
    def test_certificate_of_a_tls10_only_server_is_read(self, serve, self_signed):
        port = serve(silent_handler, self._context(self_signed, minimum=ssl.TLSVersion.TLSv1, maximum=ssl.TLSVersion.TLSv1, legacy=True))
        connected = tlscert.connect("127.0.0.1", port, 5)
        assert connected is not None, "TLS 1.0 전용 서버의 인증서를 읽지 못함 (완화 설정이 적용되지 않음)"
        tls, info = connected
        tls.close()
        assert info["version"] == "TLSv1"
