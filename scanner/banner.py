"""열린 포트의 배너/서비스 식별 (스펙 4.2.2). 능동 스캔 전용.

처리 순서는 포트 번호가 아니라 시도 결과로 정한다:
  1. 알려진 TLS 포트면 TLS 핸드셰이크부터 시도
  2. TLS 성공 → 인증서 수집 후 그 TLS 소켓 위에서 HTTP 요청
  3. TLS 가 아니거나 실패 → 평문으로 서버가 먼저 말하는 배너를 한 번 기다림 (SSH, FTP, SMTP 등)
  4. 배너가 없으면 평문 HTTP 요청
  5. 그래도 식별이 안 되면(또는 HTTP 400 이면) TLS 를 마지막으로 시도 — 비표준 포트의 TLS 를 잡는다
포트 하나에 쓰는 총 시간은 SCAN_PORT_DETAIL_TIMEOUT 을 넘지 않는다.

배너와 인증서 필드는 공격자 서버가 주는 문자열이다. 여기서 제어문자를 빼지만,
화면에 넣을 때는 반드시 textContent 로만 넣어야 한다.
"""
from __future__ import annotations

import ipaddress
import socket
import time
import unicodedata
from typing import Callable, Optional, Tuple

import config
import indicators
from scanner import sshkey, tlscert


def clean_banner(data: bytes) -> Optional[str]:
    """최대 512바이트, 제어문자 제거, 공백 정리."""
    text = data[: config.SCAN_BANNER_MAX_BYTES].decode("utf-8", errors="replace")
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in text)
    text = " ".join(text.replace("�", " ").split())
    return text or None


def guess_service(banner: str, port: int) -> Optional[str]:
    """서버가 먼저 보낸 배너로 서비스를 짐작한다. 모르면 None."""
    upper = banner.upper()
    if banner.startswith("SSH-"):
        return "ssh"
    if banner.startswith("HTTP/"):
        return "http"
    if banner.startswith("RFB "):
        return "vnc"
    if banner.startswith("+OK"):
        return "pop3"
    if banner.startswith("* OK"):
        return "imap"
    if banner.startswith("220"):
        if "FTP" in upper:
            return "ftp"
        if "SMTP" in upper:
            return "smtp"
        return {21: "ftp", 25: "smtp", 587: "smtp"}.get(port)
    if "MYSQL" in upper or "MARIADB" in upper or "mysql_native_password" in banner:
        return "mysql"
    return None


def _http_request(ip: str) -> bytes:
    host = f"[{ip}]" if ipaddress.ip_address(ip).version == 6 else ip
    return (
        f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {config.SCAN_USER_AGENT}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")


def _read_response(sock, deadline: float) -> bytes:
    """헤더 끝(빈 줄)이나 시간·크기 한도까지 읽는다."""
    data = b""
    while len(data) < 4096 and b"\r\n\r\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(2048)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    return data


def parse_http(data: bytes) -> Optional[Tuple[str, Optional[int]]]:
    """HTTP 응답이면 ("상태줄 | Server: ..." 배너, 상태 코드), 아니면 None."""
    if not data.startswith(b"HTTP/"):
        return None
    lines = data.split(b"\r\n\r\n", 1)[0].split(b"\n")
    status_line = clean_banner(lines[0][:200]) or "HTTP"
    parts = status_line.split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    server = None
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"server":
            server = clean_banner(value.strip()[:200])
            break
    banner = f"{status_line} | Server: {server}" if server else status_line
    return banner[: config.SCAN_BANNER_MAX_BYTES], code


def _try_tls(ip: str, port: int, result: dict, cap: Callable[[float], float], deadline: float) -> bool:
    connected = tlscert.connect(ip, port, cap(config.SCAN_CONNECT_TIMEOUT + 1.5))
    if connected is None:
        return False
    tls_sock, info = connected
    result["tls"] = info
    result["service"] = config.SCAN_TLS_SERVICE_NAMES.get(port, "tls")
    result["banner"] = None
    try:
        tls_sock.settimeout(cap(2.0))
        tls_sock.sendall(_http_request(ip))
        data = _read_response(tls_sock, min(deadline, time.monotonic() + 2.5))
    except OSError:
        data = b""
    finally:
        try:
            tls_sock.close()
        except OSError:
            pass
    http = parse_http(data)
    if http is not None:
        result["service"] = "https"
        result["banner"] = http[0]
    elif data:
        # TLS 위에서 서버가 먼저 말하는 프로토콜 (imaps, pop3s, smtps 등)
        result["banner"] = clean_banner(data)
        guessed = guess_service(result["banner"] or "", port)
        if guessed and port not in config.SCAN_TLS_SERVICE_NAMES:
            result["service"] = f"{guessed} (tls)"
    return True


def _try_plain(ip: str, port: int, cap: Callable[[float], float], deadline: float):
    """평문 접속. ("banner", 문자열) | ("http", 배너, 코드) | None 을 돌려준다."""
    try:
        sock = socket.create_connection((ip, port), timeout=cap(config.SCAN_CONNECT_TIMEOUT))
    except OSError:
        return None
    try:
        # 서버가 먼저 말하는지 한 번만 기다린다.
        sock.settimeout(cap(config.SCAN_BANNER_RECV_TIMEOUT))
        try:
            first = sock.recv(config.SCAN_BANNER_MAX_BYTES)
        except socket.timeout:
            first = None  # 조용한 서버: 같은 연결로 HTTP 를 시도한다
        except OSError:
            return None
        if first == b"":
            return None  # 상대가 바로 끊었다
        if first:
            banner = clean_banner(first)
            if banner:
                http = parse_http(first)
                return ("http", http[0], http[1]) if http else ("banner", banner)
        if deadline - time.monotonic() <= 0:
            return None
        try:
            sock.settimeout(cap(2.0))
            sock.sendall(_http_request(ip))
        except OSError:
            return None
        http = parse_http(_read_response(sock, min(deadline, time.monotonic() + 2.5)))
        return ("http", http[0], http[1]) if http else None
    finally:
        sock.close()


def identify(ip: str, port: int) -> dict:
    """열린 포트 하나를 식별해 스펙 4.2.5 의 service·banner·tls·ssh 를 돌려준다."""
    deadline = time.monotonic() + config.SCAN_PORT_DETAIL_TIMEOUT
    result = {"service": None, "banner": None, "tls": None, "ssh": None}

    def cap(seconds: float) -> float:
        return max(0.05, min(seconds, deadline - time.monotonic()))

    def expired() -> bool:
        return deadline - time.monotonic() <= 0.05

    tried_tls = False
    if port in config.SCAN_TLS_PORTS:
        tried_tls = True
        if _try_tls(ip, port, result, cap, deadline):
            return result

    plain = None if expired() else _try_plain(ip, port, cap, deadline)
    if plain is not None and plain[0] == "banner":
        result["banner"] = plain[1]
        result["service"] = guess_service(plain[1], port)
        if plain[1].startswith("SSH-") and not expired():
            result["ssh"] = sshkey.collect(ip, port, cap(config.SCAN_SSH_TIMEOUT))
        return result

    if plain is not None:
        result["service"], result["banner"] = "http", plain[1]
        if plain[2] != 400:
            return result
        # 400 은 "HTTPS 포트에 평문 HTTP 를 보냈다"는 응답일 수 있다. TLS 를 확인한다.

    if not tried_tls and not expired():
        _try_tls(ip, port, result, cap, deadline)
    return result


def port_indicators(entry: dict) -> list:
    """포트 결과 하나에서 피벗용 지표를 뽑아 정규화한다 (스펙 13.2 규칙 1)."""
    pairs = []
    tls = entry.get("tls") or {}
    pairs.append(("cert_sha256", tls.get("sha256")))
    pairs.append(("cert_serial", tls.get("serial")))
    pairs.append(("cert_subject", tls.get("subject")))
    pairs.append(("cert_issuer", tls.get("issuer")))
    pairs.extend(("cert_san", name) for name in tls.get("san") or [])
    ssh = entry.get("ssh") or {}
    pairs.append(("ssh_hostkey", ssh.get("fingerprint_md5")))
    return indicators.build(pairs)
