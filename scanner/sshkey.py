"""SSH 호스트 키 수집 (스펙 4.2.4). 능동 스캔 전용.

키 교환까지만 하고 바로 끊는다. 인증(로그인)은 시도하지 않는다.
paramiko 가 없으면 지문 없이 None 을 돌려준다 (SSH 배너는 그대로 표시된다).
"""
from __future__ import annotations

import base64
import hashlib
import logging
import socket
from typing import Optional

try:
    import paramiko
except ImportError:  # 선택 의존성
    paramiko = None
else:
    # 대상 서버가 이상하게 응답할 때 paramiko 가 콘솔에 스택을 찍지 않게 한다.
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)


def fingerprints(key_blob: bytes) -> dict:
    """공개키 원본 바이트의 지문. MD5 는 콜론 hex(Shodan 표기), SHA-256 은 OpenSSH 식 base64."""
    md5 = hashlib.md5(key_blob).hexdigest()
    sha256 = base64.b64encode(hashlib.sha256(key_blob).digest()).decode("ascii").rstrip("=")
    return {
        "fingerprint_md5": ":".join(md5[i : i + 2] for i in range(0, len(md5), 2)),
        "fingerprint_sha256": sha256,
    }


def collect(ip: str, port: int, timeout: float) -> Optional[dict]:
    if paramiko is None:
        return None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    transport = None
    try:
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        result = {"key_type": str(key.get_name())[:64]}
        result.update(fingerprints(key.asbytes()))
        return result
    except Exception:  # 대상이 SSH 흉내만 내는 경우 등. 지문만 생략한다.
        return None
    finally:
        if transport is not None:
            transport.close()
        else:
            sock.close()
