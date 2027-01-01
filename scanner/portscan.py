"""능동 포트 스캔 (스펙 4.2.1)과 스캔 작업 관리.

대상 IP에 직접 TCP 접속을 시도한다. 이 PC의 IP가 대상 서버 로그에 남으므로,
API 계층에서 confirm 을 받은 요청만 여기로 들어와야 한다.

- 방식: socket TCP connect, ThreadPoolExecutor, 포트별 connect timeout
- 작업 상태는 프로세스 메모리에 둔다 (1인용). 끝난 작업은 TTL 뒤에 지운다.
- 동시에 도는 작업은 1개로 제한한다.
"""
from __future__ import annotations

import concurrent.futures
import copy
import datetime as dt
import math
import re
import secrets
import socket
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence

import config
import indicators
import security
from scanner import banner, nmapscan

_DEFAULT = object()

RUNNING, DONE, CANCELLED, ERROR = "running", "done", "cancelled", "error"


class ScanRefused(Exception):
    """스캔하면 안 되는 대상 (루프백·링크로컬·멀티캐스트·예약 대역)."""


class ScanBusy(Exception):
    """이미 진행 중인 스캔이 있다."""

    def __init__(self, job_id: str):
        super().__init__(job_id)
        self.job_id = job_id


class UnknownScope(ValueError):
    """등록되지 않은 스캔 범위."""


class BadPorts(ValueError):
    """직접 입력한 포트 목록이 올바르지 않다. 메시지는 화면에 그대로 보여 줄 수 있다."""


def parse_ports(text: object) -> List[int]:
    """"3306, 8000-8100" 같은 입력을 정렬된 포트 목록으로 바꾼다. 겹치는 포트는 한 번만 센다."""
    if not isinstance(text, str) or not text.strip():
        raise BadPorts("스캔할 포트를 입력하세요 (예: 3306, 8000-8100)")
    if len(text) > config.SCAN_PORTS_TEXT_MAX:
        raise BadPorts(f"포트 입력이 너무 김 (최대 {config.SCAN_PORTS_TEXT_MAX}자)")
    ports = set()
    # "8000 - 8100" 처럼 붙임표 둘레에 공백을 둔 것도 범위로 읽는다.
    for item in re.split(r"[\s,]+", re.sub(r"\s*-\s*", "-", text.strip())):
        if not item:
            continue
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", item)
        if match is None:
            raise BadPorts("포트는 숫자나 범위로 적어야 함 (예: 3306, 8000-8100)")
        first = int(match.group(1))
        last = int(match.group(2) or first)
        if not (1 <= first <= 65535 and 1 <= last <= 65535):
            raise BadPorts("포트는 1–65535 사이여야 함")
        if first > last:
            raise BadPorts(f"범위의 앞 숫자가 뒤보다 큼 ({first}-{last})")
        ports.update(range(first, last + 1))
    if not ports:
        raise BadPorts("스캔할 포트를 입력하세요 (예: 3306, 8000-8100)")
    return sorted(ports)


def format_ports(ports: Sequence[int]) -> str:
    """정렬된 포트 목록을 "3306,8000-8100" 처럼 짧게 적는다."""
    runs: List[List[int]] = []
    for port in ports:
        if runs and port == runs[-1][1] + 1:
            runs[-1][1] = port
        else:
            runs.append([port, port])
    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in runs)


def probe_port(ip: str, port: int, timeout: float) -> Optional[float]:
    """TCP 접속을 한 번 시도한다. 열려 있으면 응답시간(ms), 아니면 None."""
    started = time.perf_counter()
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:  # 거부, 타임아웃, 경로 없음 등은 모두 "열려 있지 않음"
        return None
    try:
        return round((time.perf_counter() - started) * 1000, 1)
    finally:
        sock.close()


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ScanJob:
    def __init__(self, ip: str, ip_class: str, scope: str, ports: Sequence[int]):
        self.id = secrets.token_urlsafe(12)
        self.ip = ip
        self.ip_class = ip_class
        self.scope = scope
        self.engine = "connect"  # "nmap" 이면 nmap 으로 실행한 작업
        self.ports = list(ports)
        # 직접 입력한 포트. 미리 정해 둔 범위면 None.
        self.port_spec = format_ports(self.ports) if scope == config.CUSTOM_SCOPE else None
        self.status = RUNNING
        self.done = 0
        self.open: List[dict] = []
        self.error: Optional[str] = None
        self.started_at = _now_iso()
        self.finished_at: Optional[str] = None
        self.finished_clock: Optional[float] = None
        self.cancel_event = threading.Event()
        self.lock = threading.Lock()
        self.thread: Optional[threading.Thread] = None

    def snapshot(self) -> dict:
        """폴링 응답용 사본. 지금까지 발견된 포트와 진행률을 담는다."""
        with self.lock:
            ports = sorted((copy.deepcopy(entry) for entry in self.open), key=lambda entry: entry["port"])
            found = [item for entry in ports for item in banner.port_indicators(entry)]
            return {
                "ok": self.status != ERROR,
                "job_id": self.id,
                "ip": self.ip,
                "ip_class": self.ip_class,
                "scope": self.scope,
                "port_spec": self.port_spec,
                "engine": self.engine,
                "origin": "active",
                "cached": False,
                "status": self.status,
                "progress": {"done": self.done, "total": len(self.ports)},
                "ports": ports,
                # 인증서·SSH 키에서 뽑아 정규화한 피벗용 지표 (스펙 13.2 규칙 1)
                "indicators": indicators.build((item["type"], item["value"]) for item in found),
                "cancel_requested": self.cancel_event.is_set(),
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "error": self.error,
            }


class ScanManager:
    """스캔 작업을 만들고, 조회하고, 취소하고, 오래된 것을 지운다."""

    def __init__(
        self,
        scopes: Optional[Dict[str, Sequence[int]]] = None,
        connect_timeout: Optional[float] = None,
        max_workers: Optional[int] = None,
        ttl: Optional[float] = None,
        probe: Callable[[str, int, float], Optional[float]] = probe_port,
        identify=_DEFAULT,
        clock: Callable[[], float] = time.monotonic,
        on_finish: Optional[Callable[[dict], None]] = None,
        allow_reserved: bool = False,
        nmap_path: Optional[str] = None,
        nmap_run: Callable = nmapscan.run,
    ):
        self.scopes = dict(config.SCAN_SCOPES if scopes is None else scopes)
        # nmap 이 설치돼 있을 때만(경로를 받았을 때만) 전체 포트 범위를 노출한다 (스펙 10장 4단계).
        self._nmap_path = nmap_path
        self._nmap_run = nmap_run
        if nmap_path:
            self.scopes[config.NMAP_SCOPE] = range(1, config.NMAP_PORT_COUNT + 1)
        self.connect_timeout = config.SCAN_CONNECT_TIMEOUT if connect_timeout is None else connect_timeout
        self.max_workers = config.SCAN_MAX_WORKERS if max_workers is None else max_workers
        self.ttl = config.SCAN_JOB_TTL if ttl is None else ttl
        self._probe = probe
        # 열린 포트의 배너·인증서·SSH 키 수집. 가짜 프로브를 쓰는 테스트에서 실제 접속이
        # 나가지 않도록, 프로브를 바꿨으면 따로 지정하지 않는 한 수집을 하지 않는다.
        if identify is _DEFAULT:
            identify = banner.identify if probe is probe_port else None
        self._identify: Optional[Callable[[str, int], dict]] = identify
        self._clock = clock
        self._on_finish = on_finish
        # 테스트에서 로컬 리스너(127.0.0.1)를 스캔할 때만 켠다. 앱은 항상 False.
        self._allow_reserved = allow_reserved
        self._jobs: Dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    # ── 공개 API ──────────────────────────────────────────────────────
    def max_seconds(self, count: int) -> int:
        """모든 포트가 응답하지 않을 때 걸리는 시간(초) 어림. 배너 수집 시간은 넣지 않는다."""
        return math.ceil(math.ceil(count / self.max_workers) * self.connect_timeout)

    def start(
        self,
        ip: object,
        scope: str,
        on_start: Optional[Callable[[dict], None]] = None,
        ports: object = None,
    ) -> ScanJob:
        """스캔 작업을 만들고 백그라운드 스레드에서 시작한다.

        잘못된 IP는 ValueError, 거부 대상은 ScanRefused, 모르는 범위는 UnknownScope,
        이미 진행 중이면 ScanBusy. scope 가 "custom" 이면 ports("3306, 8000-8100")의 포트를
        확인하고, 그 입력이 잘못됐으면 BadPorts.

        on_start 는 작업이 등록된 뒤, 스캔 스레드가 돌기 전에 그 시점의 snapshot() 으로 한 번 불린다.
        시작 기록을 여기서 남겨야 금방 끝나는 스캔에서도 "시작 → 끝" 순서가 뒤집히지 않는다.
        """
        ip_text = security.parse_ip(ip)
        ip_class = security.classify_ip(ip_text)
        if ip_class == "reserved" and not self._allow_reserved:
            raise ScanRefused("reserved_ip")
        if scope == config.CUSTOM_SCOPE:
            targets: Sequence[int] = parse_ports(ports)
        elif isinstance(scope, str) and scope in self.scopes:
            targets = self.scopes[scope]
        else:
            raise UnknownScope(str(scope)[:40])

        with self._lock:
            self._purge()
            for existing in self._jobs.values():
                if existing.status == RUNNING:
                    raise ScanBusy(existing.id)
            job = ScanJob(ip_text, ip_class, scope, targets)
            if scope == config.NMAP_SCOPE and self._nmap_path:
                job.engine = "nmap"
            self._jobs[job.id] = job

        if on_start is not None:
            try:
                on_start(job.snapshot())
            except BaseException:
                # 시작하지도 못한 작업이 "진행 중"으로 남아 다음 스캔을 막지 않게 한다.
                with self._lock:
                    self._jobs.pop(job.id, None)
                raise
        job.thread = threading.Thread(target=self._run, args=(job,), name="ipscope-scan", daemon=True)
        job.thread.start()
        return job

    def get(self, job_id: str) -> Optional[ScanJob]:
        with self._lock:
            self._purge()
            return self._jobs.get(job_id)

    def cancel(self, job_id: str) -> Optional[ScanJob]:
        """취소를 요청하고, 진행 중이던 접속 시도가 끝날 때까지 잠깐 기다린다."""
        job = self.get(job_id)
        if job is None:
            return None
        job.cancel_event.set()
        if job.thread is not None:
            # 진행 중이던 배너 수집(포트당 최대 5초)까지 기다리지는 않는다.
            # 그 사이 응답의 status 는 "running", cancel_requested 는 true 다.
            job.thread.join(timeout=self.connect_timeout + 1.0)
        return job

    # ── 내부 ──────────────────────────────────────────────────────────
    def _purge(self) -> None:
        """끝난 지 TTL이 지난 작업을 지운다. self._lock 을 잡은 상태에서 부른다."""
        now = self._clock()
        expired = [
            job_id
            for job_id, job in self._jobs.items()
            if job.finished_clock is not None and now - job.finished_clock >= self.ttl
        ]
        for job_id in expired:
            del self._jobs[job_id]

    def _probe_one(self, job: ScanJob, port: int) -> bool:
        """포트 하나를 처리한다. 접속을 시도했으면 True, 취소돼서 건너뛰었으면 False."""
        if job.cancel_event.is_set():
            return False
        latency = self._probe(job.ip, port, self.connect_timeout)
        if latency is None:
            return True

        # 열린 포트는 발견 즉시 결과에 넣어 폴링으로 바로 보이게 하고,
        # 배너·인증서·SSH 키는 수집되는 대로 같은 항목에 채운다 (스펙 4.2.5 형식).
        entry = {"port": port, "service": None, "latency_ms": latency, "banner": None, "tls": None, "ssh": None}
        with job.lock:
            job.open.append(entry)
        if self._identify is None or job.cancel_event.is_set():
            return True
        try:
            details = self._identify(job.ip, port)
        except Exception:  # 한 포트의 식별 실패가 스캔 전체를 죽이지 않게 한다
            details = None
        if isinstance(details, dict):
            with job.lock:
                for key in ("service", "banner", "tls", "ssh"):
                    entry[key] = details.get(key)
        return True

    def _run_nmap(self, job: ScanJob) -> None:
        """nmap 으로 전체 포트 + 서비스 버전을 확인한다. 결과는 끝난 뒤 한꺼번에 들어온다."""
        total = len(job.ports)

        def on_progress(task: str, percent: float) -> None:
            # 포트 스캔 단계의 진행률만 포트 수로 환산한다. 호스트 탐지 같은 다른 단계는 무시한다.
            # 끝나기 전에는 전체 수에 닿지 않게 한다(끝났는지는 실행이 끝나야 안다).
            if task == "Service scan":
                done = total - 1
            elif task in ("Connect Scan", "SYN Stealth Scan"):
                done = int(total * min(max(percent, 0.0), 100.0) / 100)
            else:
                return
            with job.lock:
                job.done = max(job.done, min(done, total - 1))

        try:
            entries = self._nmap_run(self._nmap_path, job.ip, job.cancel_event, on_progress)
        except nmapscan.NmapCancelled:
            return
        with job.lock:
            job.open.extend(entries)
            job.done = total

    def _run(self, job: ScanJob) -> None:
        status, error = DONE, None
        try:
            if job.engine == "nmap":
                self._run_nmap(job)
            else:
                self._run_connect(job)
        except nmapscan.NmapError as failure:
            status, error = ERROR, str(failure)
        except Exception:  # 내부 사정은 밖으로 내보내지 않는다
            status, error = ERROR, "스캔 중 내부 오류"

        with job.lock:
            if status == DONE and job.cancel_event.is_set() and job.done < len(job.ports):
                status = CANCELLED
            job.status = status
            job.error = error
            job.finished_at = _now_iso()
            job.finished_clock = self._clock()

        if self._on_finish is not None:
            try:
                self._on_finish(job.snapshot())
            except Exception:
                pass

    def _run_connect(self, job: ScanJob) -> None:
        workers = max(1, min(self.max_workers, len(job.ports)))
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="ipscope-probe"
        ) as pool:
            futures = [pool.submit(self._probe_one, job, port) for port in job.ports]
            for future in concurrent.futures.as_completed(futures):
                if future.result():
                    with job.lock:
                        job.done += 1
