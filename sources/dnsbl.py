"""DNSBL (스펙 4.1.7). 키 불필요.

IP 옥텟을 뒤집어 blocklist 도메인에 A 레코드를 질의한다 (예: 2.0.0.127.zen.spamhaus.org).
대상 IP로는 패킷을 보내지 않는다. 질의는 이 PC의 DNS 리졸버로만 나간다.

응답 판정 규칙:
  NXDOMAIN            → clean  (등재 아님)
  127.0.0.x           → listed (등재), code 저장
  127.255.255.0/24    → error  (등재가 아니다. blocklist 가 돌려주는 에러 코드 — "조회 불가")
                         .252 DNSBL 이름 오타 / .254 공용·오픈 리졸버 경유 질의 / .255 질의 과다
  타임아웃·SERVFAIL 등 → error
  그 밖의 주소         → error  (NXDOMAIN 을 가로채는 리졸버 등. 등재로 보지 않는다)

스팸 발송 평판 중심이라 C2·스캐너 트리아지에는 보조 지표다.
DNS 질의는 표준 라이브러리 socket 으로 직접 만든다(NXDOMAIN 과 SERVFAIL·타임아웃을 구분해야 하는데
socket.gethostbyname 으로는 구분할 수 없다).
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional, Tuple

import config
from sources import base

LISTED = "listed"
CLEAN = "clean"
ERROR = "error"

_LISTED_NET = ipaddress.ip_network("127.0.0.0/24")
_ERROR_NET = ipaddress.ip_network("127.255.255.0/24")
_ERROR_CODES = {
    "127.255.255.252": "DNSBL 이름 오타",
    "127.255.255.254": "공용·오픈 리졸버 경유 질의는 거부됨",
    "127.255.255.255": "질의 과다",
}
# 다시 물어도 같은 답이 오는 에러 코드(설정을 고치기 전에는 풀리지 않는다). 캐시 유효 시간 동안은
# 다시 묻지 않는다. 그 밖의 에러(타임아웃·SERVFAIL·질의 과다 등)는 일시적이라 다음 조회 때 다시 묻는다.
_PERMANENT_CODES = frozenset({"127.255.255.252", "127.255.255.254"})
_RCODES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}
_TYPE_A = 1
_CLASS_IN = 1


class DnsError(Exception):
    """직접 구성한 짧은 사유만 담는다 (화면에 그대로 나간다)."""


# ── 최소 DNS 클라이언트 (A 레코드 질의 하나) ──────────────────────────
def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise DnsError("잘못된 질의 이름")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _skip_name(packet: bytes, offset: int) -> int:
    """이름 하나를 건너뛴 다음 위치. 압축 포인터를 만나면 거기서 끝난다."""
    for _ in range(128):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length & 0xC0:
            break
        offset += 1 + length
    raise DnsError("응답 형식 오류")


def _parse(packet: bytes, query_id: int) -> Tuple[str, List[str]]:
    try:
        ident, flags, qdcount, ancount = struct.unpack_from("!HHHH", packet, 0)
        if ident != query_id or not flags & 0x8000:
            raise DnsError("응답 형식 오류")
        rcode = flags & 0x000F
        if rcode == 3:
            return "nxdomain", []
        if rcode != 0:
            raise DnsError(_RCODES.get(rcode, f"DNS 오류 코드 {rcode}"))

        offset = 12
        for _ in range(qdcount):
            offset = _skip_name(packet, offset) + 4
        addresses = []
        for _ in range(min(ancount, 64)):
            offset = _skip_name(packet, offset)
            rtype, rclass, _ttl, rdlength = struct.unpack_from("!HHIH", packet, offset)
            offset += 10
            if offset + rdlength > len(packet):
                raise DnsError("응답 형식 오류")
            if rtype == _TYPE_A and rclass == _CLASS_IN and rdlength == 4:
                addresses.append(socket.inet_ntoa(packet[offset:offset + 4]))
            offset += rdlength
        return "noerror", addresses
    except (struct.error, IndexError):
        raise DnsError("응답 형식 오류") from None


def _query(name: str, resolver: str, timeout: float, port: int = 53) -> Tuple[str, List[str]]:
    """resolver 에 A 레코드를 묻는다. ("nxdomain", []) 또는 ("noerror", [주소…]). 실패는 DnsError."""
    query_id = int.from_bytes(os.urandom(2), "big")
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + _encode_name(name)
    packet += struct.pack("!HH", _TYPE_A, _CLASS_IN)
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((resolver, port))  # 연결된 UDP 소켓: 다른 주소에서 온 응답은 커널이 버린다
            sock.send(packet)
            response = sock.recv(4096)
    except socket.timeout:
        raise DnsError("시간 초과") from None
    except OSError:
        raise DnsError("DNS 서버에 연결 실패") from None
    return _parse(response, query_id)


def _resolvers() -> List[str]:
    """질의에 쓸 DNS 서버. 설정에 적어 둔 것이 없으면 시스템의 resolv.conf 를 읽는다.

    사용자 입력과는 무관하다. 설정 파일과 시스템 설정에서만 온다.
    """
    candidates = list(config.DNSBL_RESOLVERS)
    if not candidates:
        try:
            with open(config.DNSBL_RESOLV_CONF, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        candidates.append(parts[1])
        except OSError:
            pass
    found = []
    for candidate in candidates:
        try:
            address = str(ipaddress.ip_address(candidate.split("%")[0]))
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    return found[:2]


# ── 판정 ─────────────────────────────────────────────────────────────
def _entry(zone: str, status: str, codes: List[str] = (), detail: Optional[str] = None) -> dict:
    codes = list(codes)
    return {"list": zone, "status": status, "code": codes[0] if codes else None, "codes": codes, "detail": detail}


def judge(zone: str, rcode: str, addresses: List[str]) -> dict:
    """DNS 응답 하나를 listed / clean / error 로 판정한다 (스펙 4.1.7 응답 판정 규칙)."""
    if rcode == "nxdomain" or not addresses:
        return _entry(zone, CLEAN)
    parsed = sorted({ipaddress.ip_address(address) for address in addresses})
    errors = [str(address) for address in parsed if address in _ERROR_NET]
    if errors:
        # 에러 코드가 하나라도 섞여 있으면 등재로 보지 않는다.
        return _entry(zone, ERROR, errors, _ERROR_CODES.get(errors[0], "blocklist 에러 코드"))
    listed = [str(address) for address in parsed if address in _LISTED_NET]
    if listed and len(listed) == len(parsed):
        return _entry(zone, LISTED, listed)
    return _entry(zone, ERROR, [str(address) for address in parsed], "예상하지 못한 응답")


def _check(zone: str, reversed_ip: str, resolvers: List[str]) -> dict:
    error = "DNS 리졸버를 찾을 수 없음"
    for resolver in resolvers:
        try:
            rcode, addresses = _query(f"{reversed_ip}.{zone}", resolver, config.DNSBL_TIMEOUT)
        except DnsError as failure:
            error = str(failure)
            continue
        except Exception:  # 한 목록의 문제가 다른 목록을 막지 않게 한다
            error = "내부 오류"
            continue
        return judge(zone, rcode, addresses)
    return _entry(zone, ERROR, detail=error)


def _settled(entry: object) -> bool:
    """저장해 둔 목록 하나를 다시 묻지 않고 써도 되는가: 등재 / 등재 아님 / 다시 물어도 같은 에러 코드."""
    if not isinstance(entry, dict) or not isinstance(entry.get("list"), str):
        return False
    if entry.get("status") in (LISTED, CLEAN):
        return True
    return entry.get("status") == ERROR and entry.get("code") in _PERMANENT_CODES


def retry_zones(result: object) -> List[str]:
    """저장해 둔 결과에서 다시 물어야 하는 목록 이름들 (일시적 에러였거나, 그때는 없던 목록)."""
    data = result.get("data") if isinstance(result, dict) else None
    if not isinstance(data, list):
        return list(config.DNSBL_LISTS)
    settled = {entry["list"] for entry in data if _settled(entry)}
    return [zone for zone in config.DNSBL_LISTS if zone not in settled]


def lookup(ip: str, reuse: Optional[dict] = None) -> dict:
    """reuse: 유효 시간 안의 저장된 결과. 주면 retry_zones(reuse) 의 목록만 DNS 로 묻고 나머지는 그대로 쓴다."""
    if not config.ENABLE_DNSBL:
        return base.skipped("disabled")
    address = ipaddress.ip_address(ip)
    if address.version != 4:
        return base.skipped("ipv6_unsupported")

    reversed_ip = ".".join(reversed(str(address).split(".")))
    resolvers = _resolvers()
    zones = list(config.DNSBL_LISTS)
    kept = {}
    if reuse is not None:
        ask = retry_zones(reuse)
        kept = {entry["list"]: entry for entry in reuse["data"] if _settled(entry) and entry["list"] not in ask} if ask != zones else {}
    ask = [zone for zone in zones if zone not in kept]
    with ThreadPoolExecutor(max_workers=max(len(ask), 1)) as pool:
        asked = dict(zip(ask, pool.map(lambda zone: _check(zone, reversed_ip, resolvers), ask)))
    entries = [kept[zone] if zone in kept else asked[zone] for zone in zones]

    result = base.ok(entries)
    if kept and isinstance(reuse.get("fetched_at"), str):
        result["fetched_at"] = reuse["fetched_at"]  # 대부분은 그때 받은 답이다
    # 조회하지 못한 목록이 있으면 "부분 결과"다. 저장은 하되(성공한 목록을 다시 묻지 않게),
    # 일시적 에러였던 목록은 다음 조회 때 그것만 다시 묻는다 (sources.run).
    result["partial"] = any(entry["status"] == ERROR for entry in entries)
    return result
