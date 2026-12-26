"""ip-api (스펙 4.1.3). 키 불필요, ⚠ 평문(HTTP).

GET http://ip-api.com/json/{ip}?fields=...
무료 엔드포인트 제약: HTTPS 미지원(조회 IP가 평문으로 노출), 분당 45회, 비상업 용도 한정.
응답 헤더 X-Rl(남은 횟수)이 0이면 X-Ttl(초) 동안 호출하지 않는다.
"""
from __future__ import annotations

import re
import threading
import time
from typing import Optional

import config
import indicators
from sources import base

_lock = threading.Lock()
_blocked_until = 0.0  # time.monotonic() 기준. 이 시각 전에는 호출하지 않는다.


def precheck() -> None:
    """서비스가 알려 준 한도가 풀리기 전이면 RateLimited. 외부 호출도, 한도 차감도 하기 전에 부른다."""
    wait = _seconds_blocked()
    if wait > 0:
        raise base.RateLimited(f"요청 한도 소진 — {wait}초 후 다시 시도", wait)


def lookup(ip: str) -> dict:
    if not config.ENABLE_IPAPI:
        return base.skipped("disabled")

    precheck()

    response = base.fetch(f"{config.IPAPI_URL.format(ip=ip)}?fields={config.IPAPI_FIELDS}")
    _note_rate_limit(response)
    if response.status_code == 429:
        raise base.RateLimited("요청 한도 초과 (429)", _seconds_blocked() or 60)
    if response.status_code != 200:
        raise base.SourceError(f"HTTP {response.status_code}")

    body = base.json_object(response)
    if body.get("status") != "success":
        raise base.SourceError(f"ip-api 실패: {base.text(body.get('message'), limit=80) or '사유 없음'}")

    as_text = base.text(body.get("as"))
    asn = _asn(as_text)
    data = {
        "country": base.text(body.get("country")),
        "city": base.text(body.get("city")),
        "isp": base.text(body.get("isp")),
        "org": base.text(body.get("org")),
        "as": as_text,
        "asn": asn,
        "asname": base.text(body.get("asname")),
        "reverse": base.text(body.get("reverse")),
        "hosting": body.get("hosting") if isinstance(body.get("hosting"), bool) else None,
        "proxy": body.get("proxy") if isinstance(body.get("proxy"), bool) else None,
        "mobile": body.get("mobile") if isinstance(body.get("mobile"), bool) else None,
        "plaintext": True,
    }
    return base.ok(data, indicators.build([("asn", asn), ("domain", data["reverse"])]))


def _asn(as_text: Optional[str]) -> Optional[str]:
    match = re.match(r"AS(\d+)\b", as_text or "")
    return f"AS{int(match.group(1))}" if match else None


def _header_int(response, name: str) -> Optional[int]:
    try:
        return int(response.headers.get(name))
    except (TypeError, ValueError):
        return None


def _note_rate_limit(response) -> None:
    global _blocked_until
    remaining = _header_int(response, "X-Rl")
    ttl = _header_int(response, "X-Ttl")
    if response.status_code == 429 or remaining == 0:
        seconds = ttl if ttl is not None and 0 < ttl <= 3600 else 60
        with _lock:
            _blocked_until = max(_blocked_until, time.monotonic() + seconds)


def _seconds_blocked() -> int:
    with _lock:
        remaining = _blocked_until - time.monotonic()
    return int(remaining) + 1 if remaining > 0 else 0
