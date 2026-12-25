"""피벗용 지표 정규화 (스펙 13.2 규칙 1, 13.3).

모든 소스 모듈은 data 외에 indicators: [{type, value}] 를 함께 돌려준다.
타입은 아래 고정 목록만 쓰고, 값은 여기서 정규화한다.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable, List, Optional, Tuple

TYPES = frozenset(
    {
        "cert_sha256",
        "cert_serial",
        "ssh_hostkey",
        "cert_subject",
        "cert_issuer",
        "jarm",
        "ja4x",
        "http_hash",
        "favicon_hash",
        "domain",
        "cert_san",
        "cidr",
        "asn",
        "file_hash",
    }
)

# 해시류: 소문자로 바꾸고 구분자(콜론·공백·하이픈)를 없앤다.
_HEX_TYPES = frozenset({"cert_sha256", "cert_serial", "ssh_hostkey", "jarm", "file_hash"})
_DOMAIN_TYPES = frozenset({"domain", "cert_san"})

_DOMAIN_RE = re.compile(r"^(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


def normalize(indicator_type: str, value: object) -> Optional[str]:
    """정규화한 값을 돌려준다. 쓸 수 없는 값이면 None."""
    if indicator_type not in TYPES:
        raise ValueError(f"알 수 없는 지표 타입: {indicator_type}")
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value).strip()
    if not text:
        return None

    if indicator_type in _HEX_TYPES:
        text = re.sub(r"[\s:\-]", "", text).lower()
        return text if re.fullmatch(r"[0-9a-f]+", text) else None
    if indicator_type in _DOMAIN_TYPES:
        text = text.lower().rstrip(".")
        return text if len(text) <= 253 and _DOMAIN_RE.match(text) else None
    if indicator_type == "asn":
        match = _ASN_RE.match(text)
        return f"AS{int(match.group(1))}" if match else None
    if indicator_type == "cidr":
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return None
    return text


def build(pairs: Iterable[Tuple[str, object]]) -> List[dict]:
    """(type, value) 쌍들을 정규화하고, 쓸 수 없는 값과 중복을 뺀 목록으로 만든다."""
    seen = set()
    result = []
    for indicator_type, value in pairs:
        normalized = normalize(indicator_type, value)
        if normalized is None or (indicator_type, normalized) in seen:
            continue
        seen.add((indicator_type, normalized))
        result.append({"type": indicator_type, "value": normalized})
    return result
