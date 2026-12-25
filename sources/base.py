"""소스 모듈 공통 도구: 외부 API 호출과 결과 형식.

결과 형식 (스펙 4장):
  성공  {"ok": True,  "data": ...}
  실패  {"ok": False, "error": "..."}
  생략  {"ok": False, "skipped": "<사유>"}
모든 결과에 origin, cached, fetched_at, indicators 가 들어간다.
"""
from __future__ import annotations

import datetime as dt
import threading
import time
from typing import Iterable, Optional
from urllib.parse import quote

import requests

import config

PASSIVE = "passive"


class SourceError(Exception):
    """화면에 그대로 보여 줘도 되는, 직접 구성한 에러 문자열만 담는다.

    requests 예외 메시지에는 URL·헤더가 섞일 수 있어 그대로 쓰지 않는다 (스펙 8장 키 관리).
    """


class RateLimited(SourceError):
    """요청 한도 때문에 지금은 조회할 수 없다. retry_after 초 뒤에 다시 시도하면 된다."""

    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


def fetch(url: str, headers: Optional[dict] = None, allow_redirects: bool = False, max_bytes: Optional[int] = None):
    """max_bytes 를 주면 본문을 그 크기까지만 읽고, 넘으면 SourceError."""
    merged = {"User-Agent": config.HTTP_USER_AGENT, "Accept": "application/json"}
    merged.update(headers or {})
    options = {"headers": merged, "timeout": config.API_TIMEOUT, "allow_redirects": allow_redirects}
    if max_bytes:
        options["stream"] = True  # 본문을 한꺼번에 받지 않고, 아래에서 크기를 세며 읽는다
    try:
        response = requests.get(url, **options)
        if max_bytes and hasattr(response, "iter_content"):
            body = b""
            for chunk in response.iter_content(65536):
                body += chunk
                if len(body) > max_bytes:
                    response.close()
                    raise SourceError("응답이 너무 큼")
            response._content, response._content_consumed = body, True
        return response
    except requests.Timeout:
        raise SourceError("시간 초과") from None
    except requests.ConnectionError:
        raise SourceError("연결 실패") from None
    except requests.RequestException:
        raise SourceError("요청 실패") from None


def json_object(response) -> dict:
    try:
        body = response.json()
    except ValueError:
        raise SourceError("응답이 JSON이 아님") from None
    if not isinstance(body, dict):
        raise SourceError("응답 형식이 예상과 다름")
    return body


def text(value: object, limit: int = 256) -> Optional[str]:
    """외부에서 온 값을 문자열로만 받아들이고 길이를 제한한다. 그 외에는 None."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def str_list(value: object, limit: int = 500) -> list:
    if not isinstance(value, list):
        return []
    return [item.strip()[:256] for item in value[:limit] if isinstance(item, str) and item.strip()]


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _result(ok_: bool, **fields) -> dict:
    result = {"ok": ok_, "origin": PASSIVE, "cached": False, "fetched_at": now_iso(), "indicators": []}
    result.update(fields)
    return result


def ok(data, indicators: Iterable[dict] = ()) -> dict:
    return _result(True, data=data, indicators=list(indicators))


def fail(error: str) -> dict:
    return _result(False, error=error)


def rate_limited(error: str, retry_after: int) -> dict:
    """한도 때문에 조회하지 못함. 화면(일괄 조회)은 retry_after 초 뒤에 다시 시도한다."""
    return _result(False, error=error, retry_after=max(1, int(retry_after)))


def skipped(reason: str, **extra) -> dict:
    return _result(False, skipped=reason, **extra)


# ── 키가 필요한 소스 공통 (스펙 4.1.4~4.1.6, 8장 키 관리) ──────────────
def api_key(name: str) -> str:
    return config.API_KEYS.get(name) or ""


def deeplink(name: str, ip: str) -> Optional[str]:
    """키가 없을 때 대신 보여 줄 외부 링크. ip 는 검증을 통과한 값이지만 URL 에는 인코딩해서 넣는다."""
    for link in config.REPUTATION_DEEPLINKS:
        if link["name"] == name:
            return link["url"].replace("{ip}", quote(ip, safe=""))
    return None


def no_api_key(name: str, ip: str) -> dict:
    return skipped("no_api_key", deeplink=deeplink(name, ip))


def non_negative_int(value: object) -> Optional[int]:
    return value if type(value) is int and value >= 0 else None


def header_int(response, name: str) -> Optional[int]:
    try:
        return int(response.headers.get(name))
    except (TypeError, ValueError):
        return None


def epoch_iso(value: object) -> Optional[str]:
    if type(value) is not int or value <= 0:
        return None
    try:
        return dt.datetime.fromtimestamp(value, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


class Backoff:
    """서비스가 "한도 초과"라고 답한 뒤, 정해진 시간 동안 그 서비스로 호출을 내보내지 않는다."""

    def __init__(self):
        self._lock = threading.Lock()
        self._until = 0.0  # time.monotonic() 기준

    def block(self, seconds: float) -> None:
        with self._lock:
            self._until = max(self._until, time.monotonic() + seconds)

    def remaining(self) -> int:
        with self._lock:
            left = self._until - time.monotonic()
        return int(left) + 1 if left > 0 else 0

    def reset(self) -> None:
        with self._lock:
            self._until = 0.0


def scrub(value, secrets: Iterable[str]):
    """결과 안의 모든 문자열에서 비밀 값(API 키)을 지운다.

    소스 모듈은 키를 결과에 넣지 않지만, 외부 서비스가 응답 본문에 키를 되돌려 보내는
    경우까지 막는 마지막 관문이다. sources.run 이 모든 결과에 적용한다.
    """
    secrets = [secret for secret in secrets if secret]
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, "[가려짐]")
        return value
    if isinstance(value, list):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {scrub(key, secrets): scrub(item, secrets) for key, item in value.items()}
    return value
