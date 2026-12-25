"""RDAP (스펙 4.1.2). 키 불필요.

GET https://rdap.org/ip/{ip} → 302 로 담당 RIR 의 RDAP 서버로 넘어간다.
rdap.org 는 10초에 10회를 넘으면 429 를 준다.

리다이렉트는 직접 따라간다: https 만, config.RDAP_ALLOWED_HOSTS 에 있는 등록기관 호스트만,
config.RDAP_MAX_REDIRECTS 번까지. 그 밖의 곳으로 넘기면 따라가지 않고 "조회 불가"로 끝낸다.
"""
from __future__ import annotations

import ipaddress
from typing import List, Optional
from urllib.parse import urljoin, urlsplit

import config
import indicators
from sources import base

_REGISTRIES = (
    ("arin", "ARIN"),
    ("ripe", "RIPE NCC"),
    ("apnic", "APNIC"),
    ("lacnic", "LACNIC"),
    ("afrinic", "AFRINIC"),
    ("registro.br", "NIC.br"),
    ("jpnic", "JPNIC"),
    ("nic.ad.jp", "JPNIC"),
    ("krnic", "KRNIC"),
    ("kisa", "KRNIC"),
    ("twnic", "TWNIC"),
    ("cnnic", "CNNIC"),
    ("idnic", "IDNIC"),
)


def lookup(ip: str) -> dict:
    url = config.RDAP_URL.format(ip=ip)
    for _hop in range(config.RDAP_MAX_REDIRECTS + 1):
        response = base.fetch(
            url, headers={"Accept": "application/rdap+json, application/json"}, max_bytes=config.RDAP_MAX_BYTES
        )
        if response.status_code not in _REDIRECTS:
            break
        url = _next_url(url, response.headers.get("Location"))
    else:
        raise base.SourceError(f"리다이렉트가 너무 많음 ({config.RDAP_MAX_REDIRECTS}번 초과)")
    if response.status_code == 404:
        return base.ok({"found": False})
    if response.status_code == 429:
        raise base.RateLimited("요청 한도 초과 (429) — 잠시 후 다시 시도", 10)
    if response.status_code != 200:
        raise base.SourceError(f"HTTP {response.status_code}")

    body = base.json_object(response)
    cidrs = _cidrs(body)
    data = {
        "found": True,
        "cidr": cidrs[0] if cidrs else None,
        "cidrs": cidrs,
        "start_address": base.text(body.get("startAddress")),
        "end_address": base.text(body.get("endAddress")),
        "handle": base.text(body.get("handle")),
        "name": base.text(body.get("name")),
        "type": base.text(body.get("type")),
        "country": base.text(body.get("country")),
        "parent_handle": base.text(body.get("parentHandle")),
        "registry": _registry(body, url),
        "org": _org(body),
        "registered": _event(body, "registration"),
        "changed": _event(body, "last changed"),
    }
    return base.ok(data, indicators.build(("cidr", cidr) for cidr in cidrs))


_REDIRECTS = frozenset({301, 302, 303, 307, 308})


def _next_url(current: str, location: object) -> str:
    """리다이렉트로 넘어갈 주소. https 이고 알려진 등록기관 호스트일 때만 돌려준다."""
    if not isinstance(location, str) or not location.strip():
        raise base.SourceError("리다이렉트 주소가 없음")
    try:
        target = urljoin(current, location.strip())
        parts = urlsplit(target)
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        raise base.SourceError("리다이렉트 주소를 읽을 수 없음") from None
    shown = "".join(ch for ch in host if ch.isascii() and (ch.isalnum() or ch in ".-"))[:80] or "알 수 없는 호스트"
    if parts.scheme != "https":
        raise base.SourceError(f"https 가 아닌 주소로 넘기는 리다이렉트는 따라가지 않음 ({shown})")
    known = host in config.RDAP_ALLOWED_HOSTS or host.endswith(config.RDAP_ALLOWED_SUFFIXES)
    if not known or port not in (None, 443) or parts.username or parts.password:
        raise base.SourceError(f"알려진 등록기관 RDAP 서버가 아니어서 따라가지 않음 ({shown})")
    return target


def _cidrs(body: dict) -> List[str]:
    found = []
    entries = body.get("cidr0_cidrs")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        prefix = entry.get("v4prefix") or entry.get("v6prefix")
        try:
            found.append(str(ipaddress.ip_network(f"{prefix}/{entry.get('length')}", strict=False)))
        except ValueError:
            continue
    if not found:
        try:
            start = ipaddress.ip_address(str(body.get("startAddress")).split("/")[0])
            end = ipaddress.ip_address(str(body.get("endAddress")).split("/")[0])
            found = [str(net) for net in ipaddress.summarize_address_range(start, end)]
        except (ValueError, TypeError):
            found = []
    return list(dict.fromkeys(found))[:16]


def _registry(body: dict, final_url: str) -> Optional[str]:
    """등록기관. 응답의 port43(whois 서버)이나 최종 응답 URL의 호스트로 판단한다."""
    candidates = [base.text(body.get("port43")) or ""]
    try:
        candidates.append(urlsplit(final_url).hostname or "")
    except (ValueError, AttributeError, TypeError):
        pass
    for candidate in candidates:
        lowered = candidate.lower()
        for needle, name in _REGISTRIES:
            if needle in lowered:
                return name
    return next((c for c in candidates if c), None)


def _vcard_fn(entity: dict) -> Optional[str]:
    vcard = entity.get("vcardArray")
    if not (isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list)):
        return None
    for prop in vcard[1]:
        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
            return base.text(prop[3])
    return None


def _org(body: dict) -> Optional[str]:
    """할당 조직. registrant 역할의 엔티티 이름을 우선한다."""
    entities = body.get("entities")
    entities = [e for e in entities if isinstance(e, dict)] if isinstance(entities, list) else []
    for wanted in ("registrant", None):
        for entity in entities:
            roles = entity.get("roles") if isinstance(entity.get("roles"), list) else []
            if wanted is None and not {"administrative", "technical"} & set(map(str, roles)):
                continue
            if wanted is not None and wanted not in roles:
                continue
            name = _vcard_fn(entity)
            if name:
                return name
    return None


def _event(body: dict, action: str) -> Optional[str]:
    events = body.get("events")
    for event in events if isinstance(events, list) else []:
        if isinstance(event, dict) and event.get("eventAction") == action:
            return base.text(event.get("eventDate"), limit=40)
    return None
