"""로컬 앱 보안 검사 (스펙 6장)와 IP 검증·분류.

요청 검사 함수는 통과하면 None, 막아야 하면 (HTTP 상태 코드, 사유) 를 돌려준다.
"""
from __future__ import annotations

import hmac
import ipaddress
import secrets
import threading
from typing import Iterable, Optional, Tuple

import config

Rejection = Optional[Tuple[int, str]]

# JSON 본문을 요구하는 메서드. DELETE는 본문이 없으므로 토큰 검사로만 보호한다.
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})

_RFC1918 = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_IPV6_ULA = ipaddress.ip_network("fc00::/7")


def new_token() -> str:
    """앱 기동 시 한 번 만드는 세션 토큰."""
    return secrets.token_urlsafe(32)


class AccessGate:
    """접속 확인(설정으로 켰을 때만 쓴다): 콘솔에 찍힌 일회용 접속 주소 → HttpOnly 쿠키.

    같은 PC 의 다른 계정은 이 앱의 콘솔을 볼 수 없으므로 접속 코드를 알 수 없다.
    코드는 한 번 쓰면 바뀐다. 쿠키가 없는 브라우저가 첫 화면을 열면 새 코드를 콘솔에 한 번 찍는다.
    """

    MAX_SESSIONS = 20

    def __init__(self, port: int, out=print):
        self.port = port
        self.cookie_name = f"ipscope_session_{port}"  # 쿠키는 포트를 가리지 않으므로 이름에 포트를 넣는다
        self._out = out
        self._lock = threading.Lock()
        self._code = new_token()
        self._announced = False
        self._sessions: list = []

    def announce(self) -> None:
        """지금의 접속 주소를 콘솔에 찍는다. 같은 코드는 한 번만 찍는다."""
        with self._lock:
            if self._announced:
                return
            self._announced = True
            code = self._code
        self._out(f"IPScope 접속 주소(한 번만 쓸 수 있음): http://127.0.0.1:{self.port}/enter?code={code}")

    def redeem(self, code: object) -> Optional[str]:
        """코드가 맞으면 새 세션 값을 돌려주고 코드를 바꾼다. 틀리면 None."""
        with self._lock:
            if not isinstance(code, str) or not hmac.compare_digest(code.encode("utf-8"), self._code.encode("utf-8")):
                return None
            self._code = new_token()
            self._announced = False
            session = new_token()
            self._sessions = (self._sessions + [session])[-self.MAX_SESSIONS:]
            return session

    def valid(self, cookie: object) -> bool:
        if not isinstance(cookie, str) or not cookie:
            return False
        with self._lock:
            return any(hmac.compare_digest(cookie.encode("utf-8"), session.encode("utf-8")) for session in self._sessions)


def allowed_hosts(port: int, hostnames: Iterable[str] = config.ALLOWED_HOSTNAMES) -> frozenset:
    return frozenset(f"{name}:{port}" for name in hostnames)


def allowed_origins(port: int, hostnames: Iterable[str] = config.ALLOWED_HOSTNAMES) -> frozenset:
    return frozenset(f"http://{name}:{port}" for name in hostnames)


def check_host(host_header: Optional[str], port: int) -> Rejection:
    """DNS rebinding 차단: Host가 127.0.0.1:PORT 또는 localhost:PORT가 아니면 거부."""
    if not host_header or host_header.strip().lower() not in allowed_hosts(port):
        return 403, "허용되지 않은 Host 헤더"
    return None


def check_origin(origin_header: Optional[str], port: int) -> Rejection:
    """Origin 헤더가 있으면 자기 자신과 일치해야 한다. 없으면 통과."""
    if origin_header is None:
        return None
    if origin_header.strip().lower() not in allowed_origins(port):
        return 403, "허용되지 않은 Origin"
    return None


def check_token(sent: Optional[str], expected: str) -> Rejection:
    """세션 토큰 비교. 타이밍 공격을 피하려고 hmac.compare_digest를 쓴다."""
    if not sent or not hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8")):
        return 403, "세션 토큰이 없거나 일치하지 않음"
    return None


def check_json_content_type(method: str, mimetype: Optional[str]) -> Rejection:
    """본문이 있는 요청은 Content-Type: application/json 이어야 한다."""
    if method.upper() in BODY_METHODS and mimetype != "application/json":
        return 415, "Content-Type은 application/json 이어야 함"
    return None


def parse_ip(value: object) -> str:
    """사용자 입력을 검증해 정규화된 IP 문자열로 돌려준다 (SSRF 방지, 스펙 6장 8항).

    외부 API URL에는 이 함수가 돌려준 값만 넣는다. 호스트명·URL·포트·CIDR·정수 등
    IP 주소 리터럴이 아닌 입력은 모두 ValueError.
    """
    if not isinstance(value, str):
        raise ValueError("IP 주소는 문자열이어야 함")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("올바른 IP 주소가 아님") from None
    if getattr(ip, "scope_id", None):
        raise ValueError("zone ID가 붙은 IPv6 주소는 지원하지 않음")
    return str(ip)


def classify_ip(ip_text: str) -> str:
    """IP를 "public" | "private" | "reserved" 로 분류한다 (스펙 3.2).

    - private: 10/8, 172.16/12, 192.168/16 (IPv6는 fc00::/7)
    - reserved: 루프백·링크로컬·멀티캐스트·예약, 그 밖에 공인이 아닌 모든 대역
    """
    ip = ipaddress.ip_address(parse_ip(ip_text))
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return "reserved"
    if ip.version == 4 and any(ip in net for net in _RFC1918):
        return "private"
    if ip.version == 6 and ip in _IPV6_ULA:
        return "private"
    return "public" if ip.is_global else "reserved"
