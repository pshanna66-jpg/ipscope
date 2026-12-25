"""AbuseIPDB (스펙 4.1.5). 🔑 무료 키.

GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90
헤더 Key, Accept: application/json. 무료 플랜 check 한도: 하루 1,000회.
한도는 sources.run 의 limiter 가 호출 전에 세고, 결과는 캐시에 남는다.

키는 요청 헤더에만 넣는다(쿼리 문자열 방식은 쓰지 않는다). URL·결과·에러 문자열·로그
어디에도 넣지 않는다. 에러 문자열은 HTTP 상태 코드만으로 직접 만든다.
"""
from __future__ import annotations

from urllib.parse import quote

import config
import indicators
from sources import base

NAME = "abuseipdb"
backoff = base.Backoff()


def precheck() -> None:
    """서비스가 한도 초과라고 답한 뒤 쉬는 중이면 RateLimited. 외부 호출도, 한도 차감도 하기 전에 부른다."""
    wait = backoff.remaining()
    if wait > 0:
        raise base.RateLimited(f"AbuseIPDB 한도 초과 — {wait}초 후 다시 시도", wait)


def lookup(ip: str) -> dict:
    key = base.api_key(NAME)
    if not key:
        return base.no_api_key(NAME, ip)

    precheck()

    # IPv6 주소에는 콜론이 있어 인코딩해서 넣는다.
    url = f"{config.ABUSEIPDB_URL}?ipAddress={quote(ip, safe='')}&maxAgeInDays={config.ABUSEIPDB_MAX_AGE_DAYS}"
    response = base.fetch(url, headers={"Key": key, "Accept": "application/json"})
    status = response.status_code
    if status == 429:
        seconds = base.header_int(response, "Retry-After")
        seconds = seconds if seconds is not None and 0 < seconds <= config.DAY else config.ABUSEIPDB_BACKOFF
        backoff.block(seconds)
        raise base.RateLimited("AbuseIPDB 하루 한도 초과 (429)", seconds)
    if status in (401, 403):
        raise base.SourceError(f"API 키가 거부됨 (HTTP {status})")
    if status != 200:
        raise base.SourceError(f"HTTP {status}")
    # 서비스가 알려 준 남은 횟수가 0이면, 초기화 시각까지 호출하지 않는다.
    if base.header_int(response, "X-RateLimit-Remaining") == 0:
        seconds = base.header_int(response, "Retry-After")
        backoff.block(seconds if seconds is not None and 0 < seconds <= config.DAY else config.ABUSEIPDB_BACKOFF)

    body = base.json_object(response)
    item = body.get("data")
    if not isinstance(item, dict):
        raise base.SourceError("응답 형식이 예상과 다름")
    score = item.get("abuseConfidenceScore")
    if type(score) is not int or not 0 <= score <= 100:
        raise base.SourceError("응답 형식이 예상과 다름")

    def flag(name):
        return item.get(name) if isinstance(item.get(name), bool) else None

    data = {
        "score": score,
        "reports": base.non_negative_int(item.get("totalReports")) or 0,
        "distinct_users": base.non_negative_int(item.get("numDistinctUsers")),
        "last_reported_at": base.text(item.get("lastReportedAt"), limit=40),
        "max_age_days": config.ABUSEIPDB_MAX_AGE_DAYS,
        "country_code": base.text(item.get("countryCode"), limit=8),
        "usage_type": base.text(item.get("usageType")),
        "isp": base.text(item.get("isp")),
        "domain": base.text(item.get("domain")),
        "hostnames": base.str_list(item.get("hostnames"), limit=50),
        "is_whitelisted": flag("isWhitelisted"),
        "is_tor": flag("isTor"),
        "link": base.deeplink(NAME, ip),
    }
    pairs = [("domain", data["domain"])] + [("domain", name) for name in data["hostnames"]]
    return base.ok(data, indicators.build(pairs))
