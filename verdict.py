"""종합 판정 (참고용): 서버가 직접 받아 온 소스 결과만 보고 한 줄 판정을 낸다.

화면은 계산하지 않고 이 결과를 보여 주기만 한다. 기준값은 config.VERDICT_THRESHOLDS 한 곳에 있다.
판정은 수집된 신호를 기계적으로 분류한 것이며, 신호가 없다는 것이 안전하다는 뜻은 아니다.
"""
from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Iterable, Optional

import config

# 단계. rank 는 정렬 순서(클수록 심각). "신호가 없다"가 문제없다는 뜻은 아니므로 그런 낱말은 쓰지 않는다.
LEVELS = {
    "danger": {"label": "위험", "rank": 3},
    "warn": {"label": "주의", "rank": 2},
    "none": {"label": "특이 신호 없음", "rank": 1},
    "unknown": {"label": "판단 불가", "rank": 0},
}
NOTE = "참고용 판정입니다. 수집된 신호만으로 기계적으로 매긴 것이며, 신호가 없다는 것이 안전을 보증하지 않습니다."
# 판정에 쓰는 소스와, 근거·빠진 소스 목록에 적는 이름.
SOURCES = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "dnsbl": "블랙리스트", "internetdb": "추정 CVE"}
_KEYED = frozenset({"virustotal", "abuseipdb"})
_SKIP_WHY = {"no_api_key": "키 없음", "disabled": "꺼져 있음", "ipv6_unsupported": "IPv6 미지원"}


def _number(value) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if value == value and value not in (float("inf"), float("-inf")) else None


def _data(sources: dict, name: str):
    item = sources.get(name)
    if isinstance(item, dict) and item.get("ok") is True and isinstance(item.get("data"), (dict, list)):
        return item["data"]
    return None


def metrics(sources: dict) -> dict:
    """소스 결과에서 판정에 쓰는 숫자만 뽑는다. 모르는 값은 None."""
    out = {
        "cves": None, "dnsbl": None, "dnsbl_failed": None, "virustotal": None, "vt_malicious": None,
        "abuseipdb": None, "abuse_reporters": None,
    }
    idb = _data(sources, "internetdb")
    if isinstance(idb, dict) and idb.get("found"):
        out["cves"] = len(idb["vulns"]) if isinstance(idb.get("vulns"), list) else None
    dnsbl = _data(sources, "dnsbl")
    if isinstance(dnsbl, list):
        entries = [entry for entry in dnsbl if isinstance(entry, dict)]
        listed = sum(1 for entry in entries if entry.get("status") == "listed")
        clean = sum(1 for entry in entries if entry.get("status") == "clean")
        out["dnsbl_failed"] = len(dnsbl) - listed - clean
        if listed + clean > 0:
            out["dnsbl"] = listed  # 전부 조회 불가면 등재 수를 모른다
    vt = _data(sources, "virustotal")
    if isinstance(vt, dict) and vt.get("found") and vt.get("analyzed"):
        malicious, suspicious = _number(vt.get("malicious")), _number(vt.get("suspicious"))
        if malicious is not None or suspicious is not None:
            out["virustotal"] = (malicious or 0) + (suspicious or 0)
            out["vt_malicious"] = malicious or 0
    abuse = _data(sources, "abuseipdb")
    if isinstance(abuse, dict):
        out["abuseipdb"] = _number(abuse.get("score"))
        out["abuse_reporters"] = _number(abuse.get("distinct_users"))
    return out


def signals(values: dict, thresholds: dict) -> dict:
    """수치별 신호의 세기: "danger" / "warn" / None. 화면이 칸의 색을 정할 때 그대로 쓴다."""
    T = thresholds

    def at_least(value, limit):
        return value is not None and value >= limit

    out = {"virustotal": None, "abuseipdb": None, "dnsbl": None, "cves": None}
    if at_least(values["vt_malicious"], T["vt_malicious_danger"]):
        out["virustotal"] = "danger"
    elif at_least(values["virustotal"], T["vt_flagged_warn"]):
        out["virustotal"] = "warn"
    score = values["abuseipdb"]
    # 점수가 아주 높으면 그것만으로, 조금 낮으면 여러 사람이 신고했을 때만 위험으로 본다.
    if at_least(score, T["abuse_danger"]) or (
        at_least(score, T["abuse_danger_with_reporters"]) and at_least(values["abuse_reporters"], T["abuse_reporters_min"])
    ):
        out["abuseipdb"] = "danger"
    elif at_least(score, T["abuse_warn"]):
        out["abuseipdb"] = "warn"
    if at_least(values["dnsbl"], T["dnsbl_listed_warn"]):
        out["dnsbl"] = "warn"
    if at_least(values["cves"], T["cve_warn"]):
        out["cves"] = "warn"
    return out


def _whole(value) -> int:
    return int(round(value))


def compute(ip_class: str, sources: dict, enabled: Iterable[str], stored: bool = False, thresholds: Optional[dict] = None):
    """판정 하나: {level, label, rank, reason, evidence[], missing[], signals{}, thresholds{}, note}.

    sources: {소스 이름: sources.run 이 돌려준 결과}. enabled: 지금 켜져 있는 소스 이름.
    판정에 쓰는 소스 가운데 켜져 있는데 아직 결과가 없는 것이 있으면 None (아직 판정할 수 없음).
    stored=True 는 저장해 둔 스냅샷으로 계산할 때다(최근 조회 목록). 더 올 답이 없으므로 None 이 되지 않는다.
    """
    T = dict(config.VERDICT_THRESHOLDS if thresholds is None else thresholds)
    sources = sources if isinstance(sources, dict) else {}
    enabled = set(enabled)

    def make(level, evidence=(), missing=(), reason="", found=None):
        return {
            "level": level, "label": LEVELS[level]["label"], "rank": LEVELS[level]["rank"], "reason": reason,
            "evidence": list(evidence), "missing": list(missing),
            "signals": found or {"virustotal": None, "abuseipdb": None, "dnsbl": None, "cves": None},
            "thresholds": T, "note": NOTE,
        }

    if ip_class != "public":
        why = "사설 IP라 외부 조회를 하지 않음" if ip_class == "private" else "루프백·예약 대역이라 조회 대상이 아님"
        return make("unknown", reason=why)
    if not stored and any(name in enabled and name not in sources for name in SOURCES):
        return None

    values = metrics(sources)
    evidence, missing = [], []
    answered = 0  # 답을 준 평판·블랙리스트 소스 수
    for name, label in SOURCES.items():
        item = sources.get(name)
        if not isinstance(item, dict):
            missing.append(f"{label}({'기록 없음' if stored else '키 없음' if name in _KEYED else '꺼져 있음'})")
        elif "skipped" in item:
            missing.append(f"{label}({_SKIP_WHY.get(item.get('skipped'), '생략')})")
        elif item.get("ok") is not True or not isinstance(item.get("data"), (dict, list)):
            missing.append(f"{label}(조회 불가)")
        elif name == "virustotal":
            answered += 1
            if values["virustotal"] is None:
                evidence.append("VT 분석 결과 없음" if item["data"].get("found") else "VT 기록 없음")
            else:
                flagged, malicious = _whole(values["virustotal"]), _whole(values["vt_malicious"])
                split = f" (악성 {malicious} · 의심 {flagged - malicious})" if flagged - malicious > 0 else ""
                engines = _number(item["data"].get("engines"))
                head = f"VT {flagged}/{_whole(engines)}" if engines and engines > 0 else f"VT 탐지 {flagged}건"
                evidence.append(head + split)
        elif name == "abuseipdb":
            if values["abuseipdb"] is None:
                missing.append(f"{label}(조회 불가)")
            else:
                answered += 1
                text = f"AbuseIPDB {_whole(values['abuseipdb'])}%"
                # 신고자 수가 판정을 가르는 구간에서는 그 수도 함께 적는다.
                if T["abuse_danger_with_reporters"] <= values["abuseipdb"] < T["abuse_danger"] and values["abuse_reporters"] is not None:
                    text += f" (신고자 {_whole(values['abuse_reporters'])}명)"
                evidence.append(text)
        elif name == "dnsbl":
            if values["dnsbl"] is None:
                missing.append(f"{label}(조회 불가)")
            else:
                answered += 1
                failed = f" (조회 불가 {values['dnsbl_failed']}곳)" if values["dnsbl_failed"] else ""
                evidence.append((f"블랙리스트 {values['dnsbl']}곳 등재" if values["dnsbl"] else "블랙리스트 등재 없음") + failed)
        elif values["cves"]:
            evidence.append(f"추정 CVE {values['cves']}건")

    found = signals(values, T)
    levels = set(found.values())
    if "danger" in levels:
        return make("danger", evidence, missing, found=found)
    if "warn" in levels:
        return make("warn", evidence, missing, found=found)
    if not answered:
        return make("unknown", evidence, missing, reason="평판·블랙리스트 소스가 하나도 답하지 않음", found=found)
    return make("none", evidence, missing, found=found)


class Ledger:
    """IP마다 이 서버가 가장 최근에 내놓은 소스 결과. 판정은 화면이 보낸 값이 아니라 이것으로만 계산한다.

    메모리에만 있고, IP 수가 상한을 넘으면 오래된 것부터 버린다.
    """

    def __init__(self, max_ips: int = 5000):
        self._max = max_ips
        self._lock = threading.Lock()
        self._items: OrderedDict = OrderedDict()

    def put(self, ip: str, name: str, result: dict) -> None:
        with self._lock:
            entry = self._items.pop(ip, {})
            entry[name] = result
            self._items[ip] = entry
            while len(self._items) > self._max:
                self._items.popitem(last=False)

    def get(self, ip: str) -> dict:
        with self._lock:
            return dict(self._items.get(ip, {}))
