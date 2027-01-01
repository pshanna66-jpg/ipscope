"""IPScope 설정 상수.

포트 목록·타임아웃·API URL·딥링크 템플릿 등은 이후 단계에서 이 파일에 추가한다.
"""
import os

from dotenv import load_dotenv

load_dotenv()

# 리슨 주소는 고정이다. 환경변수로도 바꿀 수 없다 (스펙 6장 1항: 0.0.0.0 금지).
HOST = "127.0.0.1"

DEFAULT_PORT = 8765  # macOS는 5000번을 AirPlay 수신기가 쓰는 경우가 많다


def parse_port(value) -> int:
    """IPSCOPE_PORT 값을 포트 번호로. 비어 있으면 기본값, 1–65535 의 정수가 아니면 ValueError."""
    text = (value or "").strip()
    if not text:
        return DEFAULT_PORT
    try:
        port = int(text)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535 or not text.isascii() or not text.isdigit():
        raise ValueError(f"IPSCOPE_PORT 값이 올바르지 않습니다: {text[:20]!r} — 1–65535 사이의 숫자를 넣거나 비워 두세요(기본 {DEFAULT_PORT}).")
    return port


try:
    PORT = parse_port(os.environ.get("IPSCOPE_PORT"))
except ValueError as _port_error:
    # 스택 대신 알아볼 수 있는 한 줄로 끝낸다.
    raise SystemExit(f"IPScope를 시작할 수 없습니다. {_port_error}") from None

# Werkzeug 디버거는 원격 코드 실행 경로이므로 항상 꺼 둔다 (스펙 6장 1항).
DEBUG = False

# 프런트가 모든 /api/* 요청에 세션 토큰을 실어 보내는 헤더 (스펙 6장 4항).
TOKEN_HEADER = "X-IPScope-Token"

# 브라우저가 이 앱에 접속할 때 쓸 수 있는 호스트 이름. 그 외의 Host 헤더는 거부한다.
ALLOWED_HOSTNAMES = ("127.0.0.1", "localhost")

# 모든 응답에 붙이는 CSP. 인라인 스크립트·스타일 없이 static/ 파일만 쓴다 (스펙 6장 7항).
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


# 접속 확인 (기본 꺼짐). 켜면 콘솔에 찍힌 일회용 접속 주소로 들어온 브라우저만 페이지와 API 를 쓸 수 있다.
# 여러 사람이 쓰는 PC 에서는 켠다: 꺼져 있으면 같은 PC 의 다른 계정도 http://127.0.0.1:PORT/ 를 열 수 있다.
ACCESS_GATE = _env_flag("IPSCOPE_ACCESS_GATE", False)


# ── 패시브 소스 (스펙 4.1) ─────────────────────────────────────────────
# 외부 API 호스트는 코드 상수다. 사용자 입력으로 호스트를 바꿀 수 없다 (스펙 6장 8항).
# {ip} 자리에는 security.parse_ip 를 통과한 값만 들어간다.
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
RDAP_URL = "https://rdap.org/ip/{ip}"
# rdap.org 는 담당 등록기관의 RDAP 서버로 리다이렉트한다. 따라가는 곳은 아래 호스트(https)뿐이다.
#  - 5개 RIR: IANA RDAP 부트스트랩(data.iana.org/rdap/ipv4.json, ipv6.json)에 실린 호스트 (2026-12-15 확인)
#  - NIR: RIR 서버가 다시 넘기는 곳. 2026-12-15 실제 조회에서 본 것 — KRNIC(krnic.rdap.apnic.net),
#    JPNIC(jpnic.rdap.apnic.net), NIC.br(rdap.registro.br). APNIC 은 NIR 을 <이름>.rdap.apnic.net 으로
#    넘기므로 그 밑의 호스트는 접미사로 허용한다(APNIC 이 관리하는 도메인).
RDAP_ALLOWED_HOSTS = frozenset({
    "rdap.org", "www.rdap.org",
    "rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net",
    "rdap.registro.br",
})
RDAP_ALLOWED_SUFFIXES = (".rdap.apnic.net",)
RDAP_MAX_REDIRECTS = 5
RDAP_MAX_BYTES = 1_000_000  # 응답 본문 크기 상한 (정상 응답은 수십 KB 이하)
# ip-api 무료 엔드포인트는 HTTPS를 지원하지 않는다. 조회 IP가 평문으로 노출된다.
IPAPI_URL = "http://ip-api.com/json/{ip}"
IPAPI_FIELDS = "status,message,country,city,isp,org,as,asname,reverse,hosting,proxy,mobile,query"
# 평문 노출이 곤란하면 .env 에서 ENABLE_IPAPI=false 로 끈다.
ENABLE_IPAPI = _env_flag("ENABLE_IPAPI", True)

# ── DNSBL (스펙 4.1.7) ─────────────────────────────────────────────────
# 조회 IP를 뒤집어 붙인 이름을 DNS로 질의한다. 질의는 이 PC의 DNS 리졸버를 거쳐 평문으로 나간다.
ENABLE_DNSBL = _env_flag("ENABLE_DNSBL", True)
DNSBL_LISTS = ("zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org")
DNSBL_TIMEOUT = 3.0  # 질의 하나의 타임아웃(초)
# 질의에 쓸 DNS 서버(IP, 쉼표로 구분). 비워 두면 시스템 설정(resolv.conf)을 따른다.
# Spamhaus 는 공용 리졸버(8.8.8.8, 1.1.1.1 등)를 거친 질의에 에러 코드를 돌려준다.
DNSBL_RESOLVERS = tuple(
    item.strip() for item in os.environ.get("IPSCOPE_DNSBL_RESOLVERS", "").split(",") if item.strip()
)
DNSBL_RESOLV_CONF = "/etc/resolv.conf"

# ── 요청 한도 (스펙 4.1, 10장 4단계 일괄 조회) ─────────────────────────
# 소스 이름 → (횟수, 기간 초). 이 한도를 넘는 외부 호출은 서버가 내보내지 않는다.
# 공개된 한도보다 조금 낮게 잡는다. 캐시에서 꺼낸 결과는 세지 않는다.
#  - ip-api: 공개 한도 분당 45회
#  - rdap.org: 공개 한도 10초에 10회
#  - InternetDB, DNSBL: 확인된 공개 수치가 없어 보수적으로 잡은 값 (DNSBL 은 IP 하나에 질의 3번)
#  - VirusTotal 공개 API: 분당 4회 · 하루 500회 (하루 한도는 00:00 UTC 에 초기화)
#  - AbuseIPDB 무료 플랜 check: 하루 1,000회
# 한 소스에 한도를 여러 개 걸려면 ((횟수, 기간), (횟수, 기간)) 로 적는다. 전부 통과해야 호출된다.
# 하루 단위 한도는 "최근 24시간"으로 세고(달력 하루보다 엄격), 앱을 껐다 켜도 이어서 센다.
DAY = 86400
RATE_LIMITS = {
    "ipapi": (40, 60),
    "rdap": (8, 10),
    "internetdb": (10, 10),
    "dnsbl": (10, 10),
    "virustotal": ((4, 65), (480, DAY)),
    "abuseipdb": ((950, DAY),),
}
# 하루 단위 한도의 호출 시각을 남기는 파일. 소스 이름과 시각만 들어간다.
RATELIMIT_STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ratelimit.json")
# 한 번에 일괄 조회할 수 있는 IP 수. 일괄 조회는 패시브 전용이다.
BATCH_MAX_IPS = 50
# 첫 화면의 "최근 조회" 목록에 보여 줄 IP 수 상한.
RECENT_MAX_IPS = 15

# 외부 API 한 번 호출의 타임아웃(초).
API_TIMEOUT = 10
HTTP_USER_AGENT = "IPScope/0.1"

# ── 평판 소스 (스펙 4.1.4, 4.1.5) ──────────────────────────────────────
# 엔드포인트는 2026-12 각 공식 문서로 확인함 (docs.virustotal.com/reference/ip-info, docs.abuseipdb.com).
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
# 같은 요청 한 번에 관계(연결 도메인, 통신 샘플) 목록의 첫 쪽을 함께 받는다. 추가 호출은 하지 않는다.
VIRUSTOTAL_RELATIONSHIPS = "resolutions,communicating_files"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_MAX_AGE_DAYS = 90
# 서비스가 429 로 답했을 때 다시 시도하기까지 기다리는 기본 시간(초).
VIRUSTOTAL_BACKOFF = 65
ABUSEIPDB_BACKOFF = 3600

# 평판 소스 API 키. 값은 어떤 응답·로그에도 내보내지 않는다. /api/config 는 보유 여부만 알려 준다.
API_KEYS = {
    "virustotal": os.environ.get("VIRUSTOTAL_API_KEY", "").strip(),
    "abuseipdb": os.environ.get("ABUSEIPDB_API_KEY", "").strip(),
    "greynoise": os.environ.get("GREYNOISE_API_KEY", "").strip(),
}

# ── 종합 판정 기준 (verdict.py) ────────────────────────────────────────
# 판정은 서버가 계산한다. 기준값은 여기 한 곳에만 있고, .env 의 IPSCOPE_VERDICT_<이름 대문자> 로 바꿀 수 있다.
_VERDICT_DEFAULTS = {
    "vt_malicious_danger": (5, 1, 1000),  # 위험: VirusTotal 악성 탐지 엔진 수가 이 값 이상
    "abuse_danger": (75, 1, 100),  # 위험: AbuseIPDB 악용 신뢰도(%)가 이 값 이상 (신고자 수와 관계없이)
    "abuse_danger_with_reporters": (50, 1, 100),  # 위험: 신뢰도가 이 값 이상이면서 신고자가 아래 수 이상
    "abuse_reporters_min": (5, 1, 100000),  # 위 조건에 필요한 서로 다른 신고자 수
    "vt_flagged_warn": (1, 1, 1000),  # 주의: VirusTotal 악성+의심 탐지가 이 값 이상
    "abuse_warn": (25, 1, 100),  # 주의: AbuseIPDB 악용 신뢰도(%)가 이 값 이상
    "dnsbl_listed_warn": (1, 1, 100),  # 주의: 블랙리스트 등재 목록 수가 이 값 이상
    "cve_warn": (1, 1, 100000),  # 주의: 추정 CVE 수가 이 값 이상
}


def parse_threshold(name: str, value) -> int:
    """판정 기준값 하나. 비어 있으면 기본값, 범위 안의 정수가 아니면 ValueError."""
    default, low, high = _VERDICT_DEFAULTS[name]
    text = (value or "").strip()
    if not text:
        return default
    if not (text.isascii() and text.isdigit()) or not low <= int(text) <= high:
        raise ValueError(
            f"IPSCOPE_VERDICT_{name.upper()} 값이 올바르지 않습니다: {text[:20]!r} — {low}–{high} 사이의 숫자를 넣거나 비워 두세요(기본 {default})."
        )
    return int(text)


try:
    VERDICT_THRESHOLDS = {
        name: parse_threshold(name, os.environ.get(f"IPSCOPE_VERDICT_{name.upper()}")) for name in _VERDICT_DEFAULTS
    }
except ValueError as _threshold_error:
    raise SystemExit(f"IPScope를 시작할 수 없습니다. {_threshold_error}") from None

# 첫 화면에서 넣은 API 키를 두는 파일 (본인만 읽는 권한 600, git 에 올리지 않는다).
KEYS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.json")
# 화면에서 넣을 수 있는 서비스와 키를 발급받는 곳. 주소는 코드 상수다.
EDITABLE_KEYS = {
    "virustotal": {"label": "VirusTotal", "signup": "https://www.virustotal.com/gui/my-apikey"},
    "abuseipdb": {"label": "AbuseIPDB", "signup": "https://www.abuseipdb.com/account/api"},
}
KEY_MIN_LENGTH = 16
KEY_MAX_LENGTH = 200

# 조회 기록 로그 파일 (스펙 8장). 조회한 IP·소스·결과·능동 스캔 여부를 남긴다.
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ipscope.log")
# 로그 회전: 파일이 이 크기를 넘으면 ipscope.log.1, .2 … 로 밀어내고 새 파일에 이어 쓴다.
# 보관 개수를 넘는 가장 오래된 파일은 지워진다. 로그 파일은 모두 본인만 읽게(600) 만든다.
LOG_MAX_BYTES = 1_000_000  # 한 줄이 약 130바이트이므로 대략 7,500줄
LOG_BACKUP_COUNT = 5  # 회전된 파일을 몇 개까지 둘지 (지금 쓰는 파일 제외)

# ── 캐시 (스펙 8장, 13.2 규칙 2) ───────────────────────────────────────
# 패시브 소스의 성공 결과만 SQLite 파일 하나에 쌓는다. 능동 스캔 결과는 캐시하지 않는다.
# 조사한 IP가 파일에 남는 것이 곤란하면 .env 에서 IPSCOPE_CACHE=false 로 끈다.
CACHE_ENABLED = _env_flag("IPSCOPE_CACHE", True)
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache.sqlite")
CACHE_TTL = 6 * 3600  # 기본 유효 시간(초)
# 소스별로 다르게 두려면 여기에 {"소스 이름": 초} 로 적는다. 0 이면 그 소스는 캐시를 읽지 않는다.
CACHE_TTL_BY_SOURCE = {}


def _env_days(name: str) -> int:
    """0 이상의 정수 일수. 비었거나 잘못된 값이면 0(끔)."""
    try:
        return max(0, int(os.environ.get(name, "").strip() or "0"))
    except ValueError:
        return 0


# 오래된 스냅샷 정리. 기본은 0 = 지우지 않는다(쌓기만 한다, 13.2 규칙 2).
# .env 에서 IPSCOPE_CACHE_MAX_AGE_DAYS=30 처럼 켜면 그보다 오래된 스냅샷을 지운다.
# 앱을 켤 때 한 번, 그 뒤로는 아래 간격마다 한 번 정리한다. 직접 하려면: python -m cleanup
CACHE_MAX_AGE_DAYS = _env_days("IPSCOPE_CACHE_MAX_AGE_DAYS")
CACHE_PRUNE_INTERVAL = 3600  # 자동 정리를 다시 하기까지의 간격(초)

# ── 딥링크 템플릿 (스펙 4.1.4~4.1.6, 13.2 규칙 4) ──────────────────────
# 키가 없는 평판 소스는 이 링크 버튼으로 대체한다. {ip} 는 프런트에서 encodeURIComponent 로 채운다.
REPUTATION_DEEPLINKS = (
    {"name": "virustotal", "label": "VirusTotal", "url": "https://www.virustotal.com/gui/ip-address/{ip}"},
    {"name": "abuseipdb", "label": "AbuseIPDB", "url": "https://www.abuseipdb.com/check/{ip}"},
    {"name": "greynoise", "label": "GreyNoise", "url": "https://viz.greynoise.io/ip/{ip}"},
)

# ── 능동 스캔 (스펙 4.2.1) ─────────────────────────────────────────────
# 대상에 직접 접속하는 기능이다. opt-in + 확인을 거친 요청만 실행한다.
SCAN_PORTS_COMMON = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 465, 587, 993, 995, 1433, 1521, 3306,
    3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
)
# nmap 의 TCP 상위 100개 포트.
SCAN_PORTS_TOP100 = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53,
    79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445,
    465, 513, 514, 515, 543, 544, 548, 554, 587, 631,
    646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
    2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
    6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
    9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
)
# 미리 정해 둔 스캔 범위. 그 밖의 포트는 아래 "직접 입력"으로 지정한다 (전체는 1-65535).
SCAN_SCOPES = {"common": SCAN_PORTS_COMMON, "top100": SCAN_PORTS_TOP100}
SCAN_SCOPE_LABELS = {"common": "Common", "top100": "Top 100"}
# 포트 직접 입력: "3306, 8000-8100" 처럼 적은 포트만 확인한다. 단일 능동 스캔에서만 쓴다.
CUSTOM_SCOPE = "custom"
SCAN_SCOPE_LABELS[CUSTOM_SCOPE] = "직접 입력"
SCAN_PORTS_TEXT_MAX = 1000  # 입력 글자 수의 상한

# ── nmap 연동 (스펙 10장 4단계) ────────────────────────────────────────
# nmap 이 설치돼 있을 때만 스캔 범위 목록에 나온다. 전체 포트 + 서비스 버전 확인.
NMAP_BINARY = "nmap"
NMAP_SCOPE = "nmap_all"
NMAP_ARGS = ("-sV", "-p-", "-n")  # -n: 대상의 역방향 DNS 질의를 하지 않는다
NMAP_STATS_EVERY = "5s"  # 진행률을 내놓는 간격
NMAP_TIMEOUT = 3600.0  # 이 시간을 넘기면 중단한다(초)
NMAP_PORT_COUNT = 65535
SCAN_SCOPE_LABELS[NMAP_SCOPE] = "nmap 전체 포트 (-sV)"

# ── 대량 포트 스캔 (Go 엔진, goscan/) ──────────────────────────────────
# IP 수천 개의 포트를 한꺼번에 확인한다. bin/ 에 빌드된 엔진이 있을 때만 쓸 수 있다 (start.sh 가 Go 가 있으면 빌드).
BULK_SCAN_BINARY = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "bin", "ipscope-scan" + (".exe" if os.name == "nt" else "")
)
BULK_SCAN_SCOPES = ("common", "top100")  # nmap 전체 포트는 대량 스캔에 쓰지 않는다
BULK_SCAN_WORKERS = 2000  # 동시에 열어 두는 접속 수의 상한. 실제 속도는 아래 BULK_SCAN_RATE 가 정한다
BULK_SCAN_TIMEOUT = 3600.0  # 이 시간을 넘기면 중단한다(초)
BULK_SCAN_LINE_MAX = 65536  # 엔진이 내놓는 한 줄의 최대 길이(바이트)


def parse_bulk_setting(name: str, value, default: int, low: int, high: int) -> int:
    """대량 스캔 설정값 하나. 비어 있으면 기본값, 범위 안의 정수가 아니면 ValueError."""
    text = (value or "").strip()
    if not text:
        return default
    if not (text.isascii() and text.isdigit()) or not low <= int(text) <= high:
        raise ValueError(f"{name} 값이 올바르지 않습니다: {text[:20]!r} — {low}–{high} 사이의 숫자를 넣거나 비워 두세요(기본 {default}).")
    return int(text)


try:
    # 한 번에 스캔할 수 있는 IP 수
    BULK_SCAN_MAX_IPS = parse_bulk_setting("IPSCOPE_BULK_SCAN_MAX_IPS", os.environ.get("IPSCOPE_BULK_SCAN_MAX_IPS"), 5000, 1, 65536)
    # 1초에 새로 시작하는 접속 수의 상한
    BULK_SCAN_RATE = parse_bulk_setting("IPSCOPE_BULK_SCAN_RATE", os.environ.get("IPSCOPE_BULK_SCAN_RATE"), 1000, 1, 100000)
except ValueError as _bulk_error:
    raise SystemExit(f"IPScope를 시작할 수 없습니다. {_bulk_error}") from None

SCAN_CONNECT_TIMEOUT = 1.5  # 포트별 connect 타임아웃(초)
SCAN_MAX_WORKERS = 100
SCAN_JOB_TTL = 600  # 끝난 스캔 작업을 메모리에 두는 시간(초)

# ── 배너·인증서·SSH 키 수집 (스펙 4.2.2~4.2.4) ─────────────────────────
# 이 포트들은 평문 배너를 기다리지 않고 TLS 핸드셰이크부터 시도한다.
SCAN_TLS_PORTS = frozenset({443, 465, 636, 853, 990, 992, 993, 995, 2376, 4443, 5061, 6443, 8443, 9443})
# TLS 위에서 HTTP가 아닌 응답이 왔을 때 붙이는 서비스 이름.
SCAN_TLS_SERVICE_NAMES = {465: "smtps", 636: "ldaps", 853: "dns-over-tls", 990: "ftps", 993: "imaps", 995: "pop3s"}

SCAN_PORT_DETAIL_TIMEOUT = 5.0  # 열린 포트 하나의 배너·인증서 수집에 쓰는 총 시간 상한(초)
SCAN_BANNER_RECV_TIMEOUT = 2.0  # 서버가 먼저 말하기를 기다리는 시간(초)
SCAN_BANNER_MAX_BYTES = 512
SCAN_SSH_TIMEOUT = 5.0

# 대상 서버에 보내는 HTTP 요청의 User-Agent. 대상 서버 로그에 그대로 남는다.
SCAN_USER_AGENT = os.environ.get("IPSCOPE_SCAN_USER_AGENT", "").strip() or "Mozilla/5.0"

# ── 피벗 딥링크 템플릿 (스펙 4.3, 13.2 규칙 4) ─────────────────────────
# 지표 종류 → 검색 링크. 화면에서 링크만 만들고 API 호출은 하지 않는다.
# 나중에 API 피벗으로 바꿀 자리이므로 지표 → 검색 매핑은 여기 한 곳에만 둔다.
# {value}: 지표 값, {decimal}: 시리얼의 10진수 표기. 프런트가 encodeURIComponent 로 채운다.
#
# 문법 확인 상태 (2026-12-15 점검. 링크별 표는 README "피벗 검색 링크 확인 상태"):
#  - crt.sh: ?q={sha256} 를 공개 인증서(ISRG Root X1)의 값으로 실제로 열어 그 인증서가 나오는 것을
#    확인함. 대문자·소문자 모두 된다. 자체 서명 인증서는 CT 로그에 없어 결과가 없다.
#  - Shodan: 필터 이름과 /search?query= 형식은 필터 목록(shodan.io/search/filters)으로 확인함.
#    ssl.cert.fingerprint 는 SHA-1 이다(Advanced Search 화면의 "SHA1 hash of certificate").
#    ssl.cert.serial 은 10진수다: 배너 규격(datapedia.shodan.io)에서 serial 이 integer 이고,
#    공식 블로그의 ssl.cert.serial 집계 값도 10진수다. 16진수를 받는지는 확인하지 못했다.
#  - Shodan SSH 지문: 검색 필터는 ssh.hassh, ssh.type 뿐이라 지문 전용 필터가 없다. Shodan 의 SSH 배너
#    본문에 "Fingerprint: aa:bb:…"(콜론으로 나눈 MD5, 이 앱과 같은 표기)가 들어 있는 것을 공개 호스트
#    페이지에서 확인했으므로, 배너 본문을 찾는 따옴표 검색으로 둔다.
#  - Censys: 필드명 host.services.cert.fingerprint_sha256, cert.fingerprint_sha256,
#    cert.parsed.serial_number_hex(소문자 16진수), cert.parsed.subject.common_name, 정확히 일치를 뜻하는
#    = 연산자, https://platform.censys.io/search?q= 형식을 문서(docs.censys.com)로 확인함.
#  - Shodan 의 필터 검색과 Censys 검색은 로그인해야 열리므로, 링크가 실제로 결과를 돌려주는지는
#    확인하지 못했다(문서와 공개 페이지까지만 확인). Censys 는 비로그인 요청이 403 으로 거부됐다.
_SHODAN = "https://www.shodan.io/search?query="
_CENSYS = "https://platform.censys.io/search?q="
PIVOT_DEEPLINKS = {
    "cert_sha256": (
        {"label": "Censys 호스트", "url": _CENSYS + "host.services.cert.fingerprint_sha256%3D%22{value}%22"},
        {"label": "Censys 인증서", "url": _CENSYS + "cert.fingerprint_sha256%3D%22{value}%22"},
        {"label": "crt.sh", "url": "https://crt.sh/?q={value}"},
    ),
    "cert_sha1": ({"label": "Shodan", "url": _SHODAN + "ssl.cert.fingerprint%3A{value}"},),
    "cert_serial": (
        {"label": "Shodan", "url": _SHODAN + "ssl.cert.serial%3A{decimal}"},
        {"label": "Censys", "url": _CENSYS + "cert.parsed.serial_number_hex%3D%22{value}%22"},
    ),
    "cert_subject_cn": (
        {"label": "Shodan", "url": _SHODAN + "ssl.cert.subject.cn%3A%22{value}%22"},
        {"label": "Censys", "url": _CENSYS + "cert.parsed.subject.common_name%3D%22{value}%22"},
    ),
    "cert_issuer_cn": ({"label": "Shodan", "url": _SHODAN + "ssl.cert.issuer.cn%3A%22{value}%22"},),
    "ssh_md5": ({"label": "Shodan", "url": _SHODAN + "%22{value}%22"},),
}
