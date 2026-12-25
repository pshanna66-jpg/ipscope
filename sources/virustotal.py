"""VirusTotal (스펙 4.1.4). 🔑 무료 키.

GET https://www.virustotal.com/api/v3/ip_addresses/{ip}   (헤더 x-apikey)
공개 API 한도: 분당 4회 · 하루 500회(00:00 UTC 초기화), 비상업 용도 한정.
한도는 sources.run 의 limiter 가 호출 전에 세고, 결과는 캐시에 남는다.

키는 요청 헤더에만 넣는다. URL·결과·에러 문자열·로그 어디에도 넣지 않는다.
에러 문자열은 HTTP 상태 코드만으로 직접 만든다(서비스가 보낸 본문을 옮겨 적지 않는다).
"""
from __future__ import annotations

from typing import Optional, Tuple

import config
import indicators
from sources import base

NAME = "virustotal"
backoff = base.Backoff()

_STAT_KEYS = ("malicious", "suspicious", "harmless", "undetected", "timeout")


def precheck() -> None:
    """서비스가 한도 초과라고 답한 뒤 쉬는 중이면 RateLimited. 외부 호출도, 한도 차감도 하기 전에 부른다."""
    wait = backoff.remaining()
    if wait > 0:
        raise base.RateLimited(f"VirusTotal 한도 초과 — {wait}초 후 다시 시도", wait)


def lookup(ip: str) -> dict:
    key = base.api_key(NAME)
    if not key:
        return base.no_api_key(NAME, ip)

    precheck()

    url = f"{config.VIRUSTOTAL_URL.format(ip=ip)}?relationships={config.VIRUSTOTAL_RELATIONSHIPS}"
    response = base.fetch(url, headers={"x-apikey": key})
    status = response.status_code
    if status == 404:
        # 에러가 아니라 "VirusTotal 에 이 IP의 기록이 없음".
        return base.ok(_data(ip, found=False))
    if status == 429:
        # 분당 한도인지 하루 한도인지는 응답으로 구분할 수 없다. 일단 한 주기만큼 쉰다.
        backoff.block(config.VIRUSTOTAL_BACKOFF)
        raise base.RateLimited("VirusTotal 한도 초과 (429)", config.VIRUSTOTAL_BACKOFF)
    if status in (401, 403):
        raise base.SourceError(f"API 키가 거부됨 (HTTP {status})")
    if status != 200:
        raise base.SourceError(f"HTTP {status}")

    body = base.json_object(response)
    item = body.get("data")
    attributes = item.get("attributes") if isinstance(item, dict) else None
    if not isinstance(attributes, dict):
        raise base.SourceError("응답 형식이 예상과 다름")

    stats = attributes.get("last_analysis_stats")
    stats = stats if isinstance(stats, dict) else {}
    counts = {name: base.non_negative_int(stats.get(name)) or 0 for name in _STAT_KEYS}
    votes = attributes.get("total_votes")
    votes = votes if isinstance(votes, dict) else {}
    asn = attributes.get("asn")
    asn = f"AS{asn}" if type(asn) is int and asn > 0 else None
    relationships = item.get("relationships")
    relationships = relationships if isinstance(relationships, dict) else {}
    domains, domains_more = _related(relationships.get("resolutions"))
    files, files_more = _related(relationships.get("communicating_files"))

    data = _data(
        ip,
        found=True,
        analyzed=bool(stats),
        engines=sum(counts.values()),
        reputation=attributes.get("reputation") if type(attributes.get("reputation")) is int else None,
        votes_harmless=base.non_negative_int(votes.get("harmless")),
        votes_malicious=base.non_negative_int(votes.get("malicious")),
        last_analysis_at=base.epoch_iso(attributes.get("last_analysis_date")),
        asn=asn,
        as_owner=base.text(attributes.get("as_owner")),
        country=base.text(attributes.get("country"), limit=8),
        network=base.text(attributes.get("network"), limit=64),
        tags=base.str_list(attributes.get("tags"), limit=50),
        related_domains=domains,
        related_domains_more=domains_more,
        related_files=files,
        related_files_more=files_more,
        **counts,
    )
    return base.ok(data, indicators.build([("asn", asn), ("cidr", data["network"])]))


def _related(relationship: object) -> Tuple[Optional[int], bool]:
    """관계 하나의 건수. (건수, 그보다 더 있는지). 응답에 없으면 (None, False).

    meta.count 가 오면 그 값이 전체 건수다. 없으면 함께 온 첫 쪽의 개수를 세고,
    다음 쪽이 있다고 표시돼 있으면 "그 이상"으로 본다.
    """
    if not isinstance(relationship, dict) or not isinstance(relationship.get("data"), list):
        return None, False
    listed = len(relationship["data"])
    meta = relationship.get("meta")
    meta = meta if isinstance(meta, dict) else {}
    links = relationship.get("links")
    links = links if isinstance(links, dict) else {}
    total = base.non_negative_int(meta.get("count"))
    if total is not None:
        return total, False
    return listed, bool(meta.get("cursor") or links.get("next"))


def _data(ip: str, found: bool, **fields) -> dict:
    data = {
        "found": found,
        "analyzed": False,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "timeout": 0,
        "engines": 0,
        "reputation": None,
        "votes_harmless": None,
        "votes_malicious": None,
        "last_analysis_at": None,
        "asn": None,
        "as_owner": None,
        "country": None,
        "network": None,
        "tags": [],
        "related_domains": None,
        "related_domains_more": False,
        "related_files": None,
        "related_files_more": False,
        "link": base.deeplink(NAME, ip),
    }
    data.update(fields)
    return data
