"""TLS 인증서 수집·파싱 (스펙 4.2.3). 능동 스캔 전용.

검증을 끈 컨텍스트로 접속해 인증서를 DER 로 받고 cryptography 로 파싱한다.
(검증을 끄면 getpeercert() 의 dict 형태는 빈 값이라 쓸 수 없다.)
"""
from __future__ import annotations

import datetime as dt
import hashlib
import socket
import ssl
import unicodedata
from typing import Optional, Tuple

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

_context: Optional[ssl.SSLContext] = None


def scan_context() -> ssl.SSLContext:
    """스캔 전용 TLS 컨텍스트. 자체 서명 인증서를 읽으려고 검증을 끈다.

    ⚠ 외부 API 호출(sources/)에는 절대 쓰지 않는다. 대상의 인증서를 읽기만 하는 용도다.
    """
    global _context
    if _context is None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # 오래된 서버의 인증서도 읽을 수 있게 가능한 범위에서 하한을 낮춘다.
        for relax in (
            lambda: setattr(context, "minimum_version", ssl.TLSVersion.TLSv1),
            lambda: context.set_ciphers("ALL:@SECLEVEL=0"),
            # OpenSSL 3 은 RFC 5746 재협상 확장이 없는 오래된 서버와의 접속을 기본으로 거부한다.
            lambda: setattr(context, "options", context.options | getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)),
        ):
            try:
                relax()
            except (ValueError, ssl.SSLError, AttributeError):
                pass
        _context = context
    return _context


def clean(value: object, limit: int = 256) -> Optional[str]:
    """인증서에서 온 문자열(대상 서버가 정한 값)에서 제어문자를 빼고 길이를 제한한다."""
    if not isinstance(value, str):
        return None
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in value)
    text = " ".join(text.split())
    return text[:limit] if text else None


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _common_name(name: x509.Name) -> Optional[str]:
    attributes = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return clean(attributes[0].value) if attributes else None


def parse_der(der: bytes) -> dict:
    """DER 인증서에서 피벗용 필드를 뽑는다. 해시는 파싱이 실패해도 항상 나온다."""
    info = {
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "serial": None,
        "subject_cn": None,
        "issuer_cn": None,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "san": [],
        "self_signed": None,
        "is_ca": None,
    }
    try:
        cert = x509.load_der_x509_certificate(der)
        serial = format(cert.serial_number, "x")
        info["serial"] = serial if len(serial) % 2 == 0 else "0" + serial
        info["subject"] = clean(cert.subject.rfc4514_string(), limit=512)
        info["issuer"] = clean(cert.issuer.rfc4514_string(), limit=512)
        info["subject_cn"] = _common_name(cert.subject)
        info["issuer_cn"] = _common_name(cert.issuer)
        info["not_before"] = _iso(cert.not_valid_before_utc)
        info["not_after"] = _iso(cert.not_valid_after_utc)
        info["self_signed"] = cert.subject == cert.issuer
        info["is_ca"] = _is_ca(cert)
        info["san"] = _san(cert)
    except Exception:  # 일부러 망가뜨린 인증서도 온다. 해시만이라도 남긴다.
        info["parse_error"] = True
    return info


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
    except x509.ExtensionNotFound:
        return False


def _san(cert: x509.Certificate) -> list:
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        return []
    names = list(san.get_values_for_type(x509.DNSName))
    names += [str(address) for address in san.get_values_for_type(x509.IPAddress)]
    return [name for name in (clean(name) for name in names[:100]) if name]


def connect(ip: str, port: int, timeout: float) -> Optional[Tuple[ssl.SSLSocket, dict]]:
    """TLS 핸드셰이크를 시도한다. 성공하면 (TLS 소켓, 인증서 정보), 아니면 None.

    돌려받은 소켓은 호출한 쪽이 닫는다.
    """
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    try:
        tls = scan_context().wrap_socket(raw)
    except (OSError, ValueError):  # ssl.SSLError 는 OSError 의 하위 클래스
        raw.close()
        return None
    try:
        der = tls.getpeercert(binary_form=True)
        if not der:
            tls.close()
            return None
        info = parse_der(der)
        info["version"] = tls.version()
        return tls, info
    except (OSError, ValueError):
        tls.close()
        return None
