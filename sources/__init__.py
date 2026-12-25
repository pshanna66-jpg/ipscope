"""패시브 소스 레지스트리 {이름: lookup 함수}.

/api/source/<name> 은 여기 등록된 이름만 허용한다. 각 모듈은 lookup(ip) -> dict 하나를 내놓는다.
나중에 "지표 → 호스트 목록" 피벗 소스도 같은 방식으로 등록할 수 있게 구조를 유지한다 (스펙 13.2 규칙 5).
"""
from __future__ import annotations

import config
import ratelimit
import security
from sources import abuseipdb, base, dnsbl, internetdb, ipapi, rdap, virustotal

REGISTRY = {
    "internetdb": internetdb.lookup,
    "rdap": rdap.lookup,
    "ipapi": ipapi.lookup,
    "dnsbl": dnsbl.lookup,
    "virustotal": virustotal.lookup,
    "abuseipdb": abuseipdb.lookup,
}

# API 키가 있어야 도는 소스. 키가 없으면 외부 호출 없이 딥링크로 대체된다 (스펙 2장, 4장).
# GreyNoise 는 아직 소스 모듈이 없어 여기에 없다 — 화면에서 딥링크로만 나온다.
KEYED = frozenset({"virustotal", "abuseipdb"})

# 설정에서 끌 수 있는 소스 → config 의 플래그 이름.
_ENABLE_FLAGS = {"ipapi": "ENABLE_IPAPI", "dnsbl": "ENABLE_DNSBL"}

# 소스별 요청 한도 (스펙 4.1). 외부로 나가는 호출만 센다.
limiter = ratelimit.RateLimiter(config.RATE_LIMITS, state_file=config.RATELIMIT_STATE_FILE)

# 서비스가 "한도 초과"라고 답해 쉬는 중인지 먼저 묻는 함수가 있는 소스. 쉬는 중이면 외부 호출이
# 나가지 않으므로 한도 카운터(특히 하루 한도)도 줄이지 않는다.
_PRECHECK = {"virustotal": virustotal, "abuseipdb": abuseipdb, "ipapi": ipapi}

# 저장해 둔 결과의 일부만 다시 물을 수 있는 소스 (모듈이 retry_zones(result) 와 lookup(ip, reuse=) 를 내놓는다).
_REFILL = {"dnsbl": dnsbl}

# IP 분류별로 패시브 조회를 생략하는 사유 (스펙 3.2).
_SKIP_BY_CLASS = {
    "private": "private_ip",  # 외부 조회가 무의미하고 내부 IP가 밖으로 새는 것을 막는다
    "reserved": "reserved_ip",  # 루프백·링크로컬·멀티캐스트·예약
}


def enabled() -> list:
    """지금 쓸 수 있는 소스 이름 목록. 키가 필요한 소스는 키가 있을 때만 들어간다."""
    return [
        name
        for name in REGISTRY
        if (name not in _ENABLE_FLAGS or getattr(config, _ENABLE_FLAGS[name]))
        and (name not in KEYED or base.api_key(name))
    ]


def run(name: str, ip: object, cache=None, refresh: bool = False) -> dict:
    """소스 하나를 실행한다. 어떤 일이 있어도 예외를 내지 않고 결과 dict 를 돌려준다.

    외부로 나가는 모든 조회가 지나는 단일 관문이다. 여기서 IP를 다시 검증·분류하므로
    검증을 통과한 공인 IP 문자열만 소스 모듈에 전달된다.
    잘못된 IP는 ValueError, 등록되지 않은 이름은 KeyError.

    cache(cache.Cache)를 주면 공인 IP의 성공 결과를 스냅샷으로 저장하고, TTL 안의 스냅샷이
    있으면 외부 호출 없이 그것을 돌려준다(cached=True). refresh=True 면 캐시를 읽지 않고
    새로 받아 온다. 내용이 직전 스냅샷과 같으면 확인 시각만 갱신하고, 다르면 스냅샷을 하나 더 쌓는다.
    이전 스냅샷은 지우지 않는다.
    """
    lookup = REGISTRY[name]
    ip_text = security.parse_ip(ip)
    ip_class = security.classify_ip(ip_text)

    if ip_class in _SKIP_BY_CLASS:
        result = base.skipped(_SKIP_BY_CLASS[ip_class])
    elif name in KEYED and not base.api_key(name):
        # 키가 없으면 캐시도 한도도 건드리지 않고 딥링크만 돌려준다.
        result = base.no_api_key(name, ip_text)
    else:
        # 설정에서 꺼 둔 소스는 예전 캐시도 내놓지 않는다.
        use_cache = cache is not None and name in enabled()
        result = cache.get(ip_text, name) if use_cache and not refresh else None
        # 저장해 둔 결과에 일시적 에러였던 부분이 있으면, 그 부분만 다시 묻는다 (나머지는 캐시 그대로).
        reuse = None
        if result is not None and name in _REFILL and _REFILL[name].retry_zones(result):
            reuse, result = result, None
        if result is None:
            # 새로 받아 오기 전에, 비교할 직전 스냅샷을 꺼내 둔다 (TTL 과 무관하게 가장 최근 것).
            before = cache.latest(ip_text, name) if use_cache else None
            try:
                if name in _PRECHECK:
                    _PRECHECK[name].precheck()  # 백오프 중이면 여기서 끝난다 — 아래 acquire 가 세지 않는다
                wait = limiter.acquire(name) if name in enabled() else 0
                if wait > 0:
                    raise base.RateLimited(f"요청 한도 보호 — {wait}초 후 다시 시도", wait)
                result = lookup(ip_text) if reuse is None else _REFILL[name].lookup(ip_text, reuse=reuse)
            except base.RateLimited as limited:
                # 일부만 다시 물으려던 것이면, 한도 때문에 못 물어도 저장해 둔 결과는 그대로 내놓는다.
                result = reuse if reuse is not None else base.rate_limited(str(limited), limited.retry_after)
            except base.SourceError as error:
                result = base.fail(str(error))
            except Exception:  # 한 소스의 버그가 다른 소스를 막지 않게 한다 (장애 격리)
                result = base.fail("내부 오류")
            # 마지막 관문: 어떤 경로로든 결과에 API 키 값이 섞였으면 지운다 (스펙 8장 키 관리).
            # 캐시에 쌓기 전에 지워서, 파일에도 키가 남지 않게 한다.
            result = base.scrub(result, config.API_KEYS.values())
            # 일부만 조회된 결과(partial)도 저장한다 — 성공한 부분을 다시 묻지 않기 위해서다.
            # 일부만 다시 물은 결과는 확인 시각을 그대로 둔다(나머지 부분의 유효 시간이 늘어나지 않게).
            if use_cache and result is not reuse:
                cache.put(ip_text, name, result, at=cache.checked_at(ip_text, name) if reuse is not None else None)
                # 실제로 새로 받은 성공 결과에만 직전 스냅샷을 붙인다 (없으면 None = 첫 조회).
                # 화면이 "달라진 점"을 보여 주는 데만 쓰고, 캐시에는 들어가지 않는다.
                if result.get("ok") is True:
                    result["previous"] = (
                        {"fetched_at": before.get("fetched_at"), "data": before.get("data")} if before else None
                    )

    result.update(source=name, ip=ip_text, ip_class=ip_class)
    return result
