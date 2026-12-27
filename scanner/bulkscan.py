"""대량 포트 스캔: IP 수천 개의 TCP 포트를 Go 엔진(goscan/ → bin/ipscope-scan)으로 확인한다.

능동 스캔이다 — 대상에 직접 접속한다. 단일 스캔(portscan.py)과 같은 규칙을 지킨다:
확인(confirm) 없이는 시작하지 않고(app.py), 루프백·예약 대역은 거부하고, 한 번에 한 작업만 돌리고,
시작과 끝을 조회 기록에 남긴다. 엔진에는 검증을 통과한 IP 문자열만, 셸을 거치지 않고 넘긴다.
엔진이 내놓은 줄도 그대로 믿지 않는다 — 요청한 IP·포트에 대한 것만 받아들인다.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import secrets
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence

import config
import security

RUNNING, DONE, CANCELLED, ERROR = "running", "done", "cancelled", "error"
_DEFAULT = object()


class BulkUnavailable(Exception):
    """엔진(bin/ipscope-scan)이 없다."""


class BulkBusy(Exception):
    def __init__(self, job_id: str):
        super().__init__(job_id)
        self.job_id = job_id


class UnknownScope(ValueError):
    pass


class BulkRejected(ValueError):
    """대상 목록을 받아들일 수 없다. reason: empty | too_many | invalid | reserved. items: 문제가 된 입력(앞의 몇 개)."""

    def __init__(self, reason: str, items: Sequence[str] = (), count: int = 0):
        super().__init__(reason)
        self.reason = reason
        self.items = list(items)
        self.count = count


def find_engine() -> Optional[str]:
    """빌드된 엔진의 경로. 정해진 자리(bin/)에 실행할 수 있는 파일이 있을 때만 돌려준다."""
    path = config.BULK_SCAN_BINARY
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_targets(raw_ips: object, max_ips: int, allow_reserved: bool = False) -> List[tuple]:
    """입력 목록을 검증해 [(ip, ip_class)] 로. 중복은 하나로 합친다. 하나라도 문제가 있으면 전체를 거부한다."""
    if not isinstance(raw_ips, list) or not raw_ips:
        raise BulkRejected("empty")
    if len(raw_ips) > max_ips * 2 + 100:  # 중복을 걸러 내기 전에도 터무니없이 긴 목록은 읽지 않는다
        raise BulkRejected("too_many", count=len(raw_ips))
    targets, seen, invalid, reserved = [], set(), [], []
    for raw in raw_ips:
        try:
            ip = security.parse_ip(raw.strip() if isinstance(raw, str) else raw)
        except (ValueError, TypeError):
            invalid.append(str(raw)[:60])
            continue
        # ::ffff:1.2.3.4 (IPv6 로 적은 IPv4)는 엔진이 1.2.3.4 로 바꿔 스캔하고 결과도 그 이름으로 준다.
        # 여기서 먼저 같은 모양으로 바꿔야 결과를 놓치지 않고, 대역 판단과 중복 합치기도 실제 대상 기준이 된다.
        mapped = getattr(ipaddress.ip_address(ip), "ipv4_mapped", None)
        if mapped is not None:
            ip = str(mapped)
        if ip in seen:
            continue
        seen.add(ip)
        ip_class = security.classify_ip(ip)
        if ip_class == "reserved" and not allow_reserved:
            reserved.append(ip)
        targets.append((ip, ip_class))
    if invalid:
        raise BulkRejected("invalid", invalid[:10], len(invalid))
    if reserved:
        raise BulkRejected("reserved", reserved[:10], len(reserved))
    if len(targets) > max_ips:
        raise BulkRejected("too_many", count=len(targets))
    return targets


class BulkJob:
    def __init__(self, targets: Sequence[tuple], scope: str, ports: Sequence[int]):
        self.id = secrets.token_urlsafe(12)
        self.classes: Dict[str, str] = dict(targets)
        self.ips = [ip for ip, _ in targets]
        self.scope = scope
        self.ports = sorted(ports)
        self.status = RUNNING
        self.probes_done = 0
        self.hosts_done = 0
        self.hosts: List[dict] = []  # 열린 포트가 있는 호스트만, 끝난 순서대로
        # 아직 확인 중인 호스트에서 지금까지 찾은 열린 포트 {ip: {port: latency_ms}}. 끝나면 hosts 로 옮긴다.
        self.partial: Dict[str, Dict[int, Optional[float]]] = {}
        self.error: Optional[str] = None
        self.started_at = _now_iso()
        self.finished_at: Optional[str] = None
        self.finished_clock: Optional[float] = None
        self.cancel_event = threading.Event()
        self.lock = threading.Lock()
        self.thread: Optional[threading.Thread] = None
        self.process = None
        self._pending = set(self.ips)
        self._port_set = set(self.ports)

    def snapshot(self, after: int = 0) -> dict:
        """폴링 응답용 사본. hosts 는 after 번째부터 — 화면은 받은 만큼 next 를 올려 가며 이어 받는다."""
        with self.lock:
            after = max(0, min(after, len(self.hosts)))
            return {
                "ok": self.status != ERROR,
                "job_id": self.id,
                "origin": "active",
                "engine": "go",
                "scope": self.scope,
                "ports": len(self.ports),
                "status": self.status,
                "progress": {"done": self.probes_done, "total": len(self.ips) * len(self.ports)},
                "hosts_done": self.hosts_done,
                "hosts_total": len(self.ips),
                "private": sum(1 for value in self.classes.values() if value == "private"),
                "open_hosts": len(self.hosts),
                "hosts": [dict(host, open=list(host["open"])) for host in self.hosts[after:]],
                # 확인 중인 호스트의 중간 결과. 매번 통째로 준다(동시에 확인 중인 호스트만이라 작다).
                "partial": [self._partial_entry(ip) for ip in self.partial],
                "next": len(self.hosts),
                "cancel_requested": self.cancel_event.is_set(),
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "error": self.error,
            }

    def _partial_entry(self, ip: str) -> dict:
        found = [{"port": port, "latency_ms": latency} for port, latency in sorted(self.partial[ip].items())]
        return {"ip": ip, "ip_class": self.classes[ip], "open": found}

    def keep_partial(self) -> None:
        """중간에 멈췄을 때: 확인하다 만 호스트에서 찾은 포트도 결과에 남긴다(partial 표시를 붙여서)."""
        with self.lock:
            for ip in list(self.partial):
                self.hosts.append(dict(self._partial_entry(ip), partial=True))
            self.partial.clear()

    @staticmethod
    def _latency(value: object) -> Optional[float]:
        ok = isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value < 1e7
        return round(float(value), 1) if ok else None

    # 엔진이 내놓은 한 줄. 모양이 다르거나 요청하지 않은 IP·포트면 버린다.
    def take(self, line: dict) -> Optional[str]:
        """돌려주는 값: 줄의 종류("open" | "host" | "progress" | "done") 또는 버렸으면 None."""
        kind = line.get("type") if isinstance(line, dict) else None
        with self.lock:
            if kind == "open":
                ip, port = line.get("ip"), line.get("port")
                if not isinstance(ip, str) or ip not in self._pending:
                    return None
                if isinstance(port, bool) or not isinstance(port, int) or port not in self._port_set:
                    return None
                self.partial.setdefault(ip, {}).setdefault(port, self._latency(line.get("ms")))
                return kind
            if kind == "progress":
                done = line.get("probes_done")
                if isinstance(done, int) and not isinstance(done, bool):
                    self.probes_done = max(self.probes_done, min(done, len(self.ips) * len(self.ports)))
                return kind
            if kind == "host":
                ip = line.get("ip")
                if not isinstance(ip, str) or ip not in self._pending:
                    return None
                self._pending.discard(ip)
                self.partial.pop(ip, None)  # 이 줄이 그 호스트의 최종 결과다
                self.hosts_done += 1
                allowed, found = set(self.ports), []
                for entry in line.get("open") if isinstance(line.get("open"), list) else []:
                    port = entry.get("port") if isinstance(entry, dict) else None
                    latency = entry.get("ms") if isinstance(entry, dict) else None
                    if isinstance(port, bool) or not isinstance(port, int) or port not in allowed:
                        continue
                    allowed.discard(port)
                    found.append({"port": port, "latency_ms": self._latency(latency)})
                if found:
                    found.sort(key=lambda entry: entry["port"])
                    self.hosts.append({"ip": ip, "ip_class": self.classes[ip], "open": found})
                return kind
            return kind if kind == "done" else None


def _launch(args: List[str]):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(  # 셸을 거치지 않는다. 인자는 설정값과 검증된 숫자뿐이고, IP 는 표준 입력으로 준다.
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags
    )


class BulkManager:
    """대량 스캔 작업을 만들고, 조회하고, 취소하고, 오래된 것을 지운다."""

    def __init__(
        self,
        engine=_DEFAULT,
        scopes: Optional[Dict[str, Sequence[int]]] = None,
        max_ips: Optional[int] = None,
        ttl: Optional[float] = None,
        launch: Callable = _launch,
        clock: Callable[[], float] = time.monotonic,
        on_finish: Optional[Callable[[dict], None]] = None,
        allow_reserved: bool = False,
        timeout: Optional[float] = None,
    ):
        self.engine: Optional[str] = find_engine() if engine is _DEFAULT else engine
        self.scopes = {name: config.SCAN_SCOPES[name] for name in config.BULK_SCAN_SCOPES} if scopes is None else dict(scopes)
        self.max_ips = config.BULK_SCAN_MAX_IPS if max_ips is None else max_ips
        self.ttl = config.SCAN_JOB_TTL if ttl is None else ttl
        self.timeout = config.BULK_SCAN_TIMEOUT if timeout is None else timeout
        self._launch = launch
        self._clock = clock
        self._on_finish = on_finish
        # 테스트에서 로컬 리스너(127.0.0.1)를 스캔할 때만 켠다. 앱은 항상 False.
        self._allow_reserved = allow_reserved
        self._jobs: Dict[str, BulkJob] = {}
        self._lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self.engine is not None

    def command(self, job: BulkJob) -> List[str]:
        args = [
            self.engine,
            "-ports", ",".join(str(port) for port in job.ports),
            "-timeout", f"{int(config.SCAN_CONNECT_TIMEOUT * 1000)}ms",
            "-workers", str(config.BULK_SCAN_WORKERS),
            "-rate", str(config.BULK_SCAN_RATE),
            "-max-targets", str(len(job.ips)),
        ]
        return args + ["-allow-reserved"] if self._allow_reserved else args

    def start(self, raw_ips: object, scope: object, on_start: Optional[Callable[[dict, List[str]], None]] = None) -> BulkJob:
        """작업을 만들고 백그라운드에서 시작한다.

        엔진이 없으면 BulkUnavailable, 모르는 범위는 UnknownScope, 대상 목록에 문제가 있으면 BulkRejected,
        이미 진행 중이면 BulkBusy. on_start 는 엔진을 띄우기 전에 한 번 불린다(시작 기록용).
        """
        if not self.available:
            raise BulkUnavailable()
        if not isinstance(scope, str) or scope not in self.scopes:
            raise UnknownScope(str(scope)[:40])
        targets = check_targets(raw_ips, self.max_ips, self._allow_reserved)
        with self._lock:
            self._purge()
            for existing in self._jobs.values():
                if existing.status == RUNNING:
                    raise BulkBusy(existing.id)
            job = BulkJob(targets, scope, self.scopes[scope])
            self._jobs[job.id] = job
        if on_start is not None:
            try:
                on_start(job.snapshot(), list(job.ips))
            except BaseException:
                with self._lock:
                    self._jobs.pop(job.id, None)
                raise
        job.thread = threading.Thread(target=self._run, args=(job,), name="ipscope-bulk", daemon=True)
        job.thread.start()
        return job

    def get(self, job_id: str) -> Optional[BulkJob]:
        with self._lock:
            self._purge()
            return self._jobs.get(job_id)

    def latest(self) -> Optional[BulkJob]:
        """가장 최근 작업(진행 중이거나, 끝났지만 아직 지워지지 않은 것). 화면을 새로 열었을 때 이어 보여 주는 데 쓴다."""
        with self._lock:
            self._purge()
            jobs = list(self._jobs.values())
        return jobs[-1] if jobs else None

    def cancel(self, job_id: str) -> Optional[BulkJob]:
        job = self.get(job_id)
        if job is None:
            return None
        job.cancel_event.set()
        self._stop(job)
        if job.thread is not None:
            job.thread.join(timeout=3.0)
        return job

    # ── 내부 ──────────────────────────────────────────────────────────
    def _purge(self) -> None:
        now = self._clock()
        for job_id in [key for key, job in self._jobs.items() if job.finished_clock is not None and now - job.finished_clock >= self.ttl]:
            del self._jobs[job_id]

    @staticmethod
    def _stop(job: BulkJob) -> None:
        process = job.process
        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass

    def _run(self, job: BulkJob) -> None:
        finished = False
        error = None
        watchdog = None
        try:
            process = self._launch(self.command(job))
            job.process = process
            if job.cancel_event.is_set():  # 띄우는 사이에 취소됐다
                self._stop(job)
            watchdog = threading.Timer(self.timeout, self._expire, [job])
            watchdog.daemon = True
            watchdog.name = "ipscope-bulk-watchdog"
            watchdog.start()
            try:
                process.stdin.write(("\n".join(job.ips) + "\n").encode("ascii"))
                process.stdin.close()
            except OSError:
                pass  # 엔진이 먼저 끝났다 — 아래에서 종료 코드와 에러 글을 본다
            for raw in iter(lambda: process.stdout.readline(config.BULK_SCAN_LINE_MAX), b""):
                try:
                    line = json.loads(raw)
                except ValueError:
                    continue
                if job.take(line) == "done":
                    finished = True
            code = process.wait()
            if not finished and not job.cancel_event.is_set():
                detail = process.stderr.read(400).decode("utf-8", "replace").strip()
                error = security_clean(detail) or f"스캔 엔진이 비정상 종료됨 (코드 {code})"
        except Exception as problem:  # 엔진을 띄우지 못했거나 읽다가 실패
            error = f"스캔 엔진을 실행하지 못함: {type(problem).__name__}"
        finally:
            if watchdog is not None:
                watchdog.cancel()
            process = job.process
            if process is not None:
                self._stop(job)
                for stream in (process.stdin, process.stdout, process.stderr):
                    try:
                        stream.close()
                    except Exception:
                        pass
                try:
                    process.wait(timeout=5)
                except Exception:
                    process.kill()
            with job.lock:
                if job.error is None:
                    job.error = error
                if job.error:
                    job.status = ERROR
                elif job.cancel_event.is_set() and job.hosts_done < len(job.ips):
                    job.status = CANCELLED
                else:
                    job.status = DONE
                    job.probes_done = len(job.ips) * len(job.ports)
                job.finished_at = _now_iso()
                job.finished_clock = self._clock()
            job.keep_partial()  # 취소·실패로 멈췄어도 그때까지 찾은 것은 남긴다 (정상 종료면 남은 것이 없다)
            if self._on_finish is not None:
                try:
                    self._on_finish(job.snapshot(after=len(job.hosts)))
                except Exception:
                    pass

    def _expire(self, job: BulkJob) -> None:
        with job.lock:
            if job.status == RUNNING and job.error is None:
                job.error = "시간 제한을 넘겨 중단함"
        self._stop(job)


def security_clean(text: str) -> str:
    """엔진의 에러 글을 화면·기록에 넣기 전에 한 줄의 짧은 글로 만든다."""
    return "".join(ch if ch.isprintable() else " " for ch in text.splitlines()[0])[:200] if text else ""
