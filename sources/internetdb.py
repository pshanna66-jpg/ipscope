"""Shodan InternetDB (스펙 4.1.1). 키 불필요, 비상업 용도 무료.

GET https://internetdb.shodan.io/{ip}
vulns 는 소프트웨어 버전에서 유추된 값이다. 실제 취약 여부가 확인된 것이 아니다.
"""
from __future__ import annotations

import config
import indicators
from sources import base


def lookup(ip: str) -> dict:
    response = base.fetch(config.INTERNETDB_URL.format(ip=ip))
    if response.status_code == 404:
        # 에러가 아니라 "Shodan에 이 IP의 기록이 없음".
        return base.ok(_data(found=False))
    if response.status_code == 429:
        raise base.RateLimited("요청 한도 초과 (429)", 10)
    if response.status_code != 200:
        raise base.SourceError(f"HTTP {response.status_code}")

    body = base.json_object(response)
    ports = body.get("ports")
    data = _data(
        found=True,
        ports=sorted({p for p in ports if type(p) is int and 0 < p < 65536})
        if isinstance(ports, list)
        else [],
        cpes=base.str_list(body.get("cpes")),
        vulns=base.str_list(body.get("vulns")),
        hostnames=base.str_list(body.get("hostnames")),
        tags=base.str_list(body.get("tags")),
    )
    return base.ok(data, indicators.build(("domain", name) for name in data["hostnames"]))


def _data(found, ports=(), cpes=(), vulns=(), hostnames=(), tags=()) -> dict:
    return {
        "found": found,
        "ports": list(ports),
        "cpes": list(cpes),
        "vulns": list(vulns),
        "vulns_note": "버전 기반 추정 — 실제 취약 여부 미확인",
        "hostnames": list(hostnames),
        "tags": list(tags),
    }
