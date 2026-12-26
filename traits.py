"""IP 특징 배지: Tor 출구, VPN/프록시, 호스팅, 모바일망, 스캐너, CDN 같은 성격을 한눈에 보이게 한다.

판정(verdict.py)과는 따로다 — 특징은 설명일 뿐이고 위험·주의 단계에 영향을 주지 않는다 (Tor 라고 곧 악성은 아니다).
서버가 직접 받아 온 소스 결과만 본다. 새로 외부에 묻는 것은 없다. 소스가 그렇게 분류했다는 뜻이며 틀릴 수 있다.
"""
from __future__ import annotations

from typing import List

# tone: "caution" 출발지가 가려졌거나 자동화된 트래픽 / "care" 차단하면 정상 서비스가 막힐 수 있음 / "neutral" 참고
_ORDER = ("private", "reserved", "tor", "vpn", "scanner", "cdn", "hosting", "mobile", "country")
_LABELS = {
    "private": ("내부망(사설)", "neutral"),
    "reserved": ("루프백·예약 대역", "neutral"),
    "tor": ("Tor 출구", "caution"),
    "vpn": ("VPN/프록시", "caution"),
    "scanner": ("알려진 스캐너", "caution"),
    "cdn": ("CDN·공용 서비스", "care"),
    "hosting": ("호스팅/클라우드", "neutral"),
    "mobile": ("모바일망", "neutral"),
}
_SOURCE_NAMES = {"ipapi": "ip-api", "internetdb": "Shodan InternetDB", "abuseipdb": "AbuseIPDB"}
NOTE = "소스가 그렇게 분류했다는 뜻이며 틀릴 수 있습니다. 판정에는 반영하지 않습니다."


def _data(sources: dict, name: str) -> dict:
    item = sources.get(name) if isinstance(sources, dict) else None
    data = item.get("data") if isinstance(item, dict) and item.get("ok") is True else None
    return data if isinstance(data, dict) else {}


def compute(ip_class: str, sources: dict) -> List[dict]:
    """[{key, label, tone, basis}] — 정해진 순서로. basis 는 그렇게 본 소스 이름들."""
    if ip_class == "private":
        return [_trait("private", [])]
    if ip_class != "public":
        return [_trait("reserved", [])]

    ipapi, idb, abuse = _data(sources, "ipapi"), _data(sources, "internetdb"), _data(sources, "abuseipdb")
    tags = {tag.lower() for tag in idb.get("tags", []) if isinstance(tag, str)} if isinstance(idb.get("tags"), list) else set()
    usage = abuse.get("usage_type").lower() if isinstance(abuse.get("usage_type"), str) else ""
    found = {}

    def mark(key, source, yes):
        if yes:
            found.setdefault(key, []).append(source)

    mark("tor", "abuseipdb", abuse.get("is_tor") is True)
    mark("tor", "internetdb", "tor" in tags)
    mark("vpn", "ipapi", ipapi.get("proxy") is True)
    mark("vpn", "internetdb", bool(tags & {"vpn", "proxy"}))
    mark("scanner", "internetdb", "scanner" in tags)
    mark("cdn", "internetdb", "cdn" in tags)
    mark("cdn", "abuseipdb", abuse.get("is_whitelisted") is True or "content delivery" in usage)
    mark("hosting", "ipapi", ipapi.get("hosting") is True)
    mark("hosting", "internetdb", "cloud" in tags)
    mark("hosting", "abuseipdb", "data center" in usage or "web hosting" in usage)
    mark("mobile", "ipapi", ipapi.get("mobile") is True)
    mark("mobile", "abuseipdb", "mobile isp" in usage)
    # ip-api 는 Tor 출구도 proxy 로 묶어 알린다. Tor 로 확인됐으면 VPN/프록시 배지는 겹쳐 달지 않는다.
    if "tor" in found and found.get("vpn") == ["ipapi"]:
        del found["vpn"]

    out = [_trait(key, found[key]) for key in _ORDER if key in found]
    country = ipapi.get("country")
    if isinstance(country, str) and country.strip():
        out.append({"key": "country", "label": country.strip()[:60], "tone": "neutral", "basis": [_SOURCE_NAMES["ipapi"]]})
    return out


def _trait(key: str, sources: List[str]) -> dict:
    label, tone = _LABELS[key]
    return {"key": key, "label": label, "tone": tone, "basis": [_SOURCE_NAMES[name] for name in sources]}
