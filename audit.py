"""조회 기록 로그 (스펙 8장): 조회한 IP, 실행한 소스, 결과, 능동 스캔 여부를 파일에 남긴다.

API 키나 세션 토큰, 외부에서 온 문자열은 기록하지 않는다. 검증을 통과한 IP와
코드가 정한 고정 값만 쓴다.
"""
from __future__ import annotations

import glob
import logging
import logging.handlers
import os
from typing import Optional

import config

_logger = logging.getLogger("ipscope.audit")
_logger.setLevel(logging.INFO)
_logger.propagate = False


def _make_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class PrivateRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """크기 기준으로 회전하고, 만드는 파일을 모두 본인만 읽게(600) 하는 로그 핸들러.

    조사한 IP 목록이 들어 있으므로 cache.sqlite 와 같은 권한으로 둔다.
    """

    def _open(self):
        # 처음부터 600 으로 만든다. 이미 있던 파일도 600 으로 고친다.
        descriptor = os.open(self.baseFilename, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        _make_private(self.baseFilename)
        return os.fdopen(descriptor, "a", encoding=self.encoding)

    def doRollover(self):
        super().doRollover()
        for path in rotated_files(self.baseFilename):
            _make_private(path)


def rotated_files(path: str) -> list:
    """회전돼 밀려난 로그 파일들 (ipscope.log.1, .2 …)."""
    return sorted(name for name in glob.glob(glob.escape(path) + ".*") if name[len(path) + 1 :].isdigit())


def configure(path: str, max_bytes: Optional[int] = None, backup_count: Optional[int] = None) -> None:
    for handler in list(_logger.handlers):
        _logger.removeHandler(handler)
        handler.close()
    # 예전에 다른 권한으로 만들어진 파일도 지금 600 으로 고친다.
    for existing in [path] + rotated_files(path):
        if os.path.exists(existing):
            _make_private(existing)
    handler = PrivateRotatingFileHandler(
        path,
        maxBytes=config.LOG_MAX_BYTES if max_bytes is None else max_bytes,
        backupCount=config.LOG_BACKUP_COUNT if backup_count is None else backup_count,
        encoding="utf-8",
        delay=True,
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S%z"))
    _logger.addHandler(handler)


def lookup(result: dict) -> None:
    """sources.run 의 결과 하나를 한 줄로 남긴다."""
    if result.get("ok"):
        outcome = "ok"
    elif "skipped" in result:
        outcome = f"skipped:{result['skipped']}"
    else:
        outcome = "error"
    _logger.info(
        "lookup ip=%s class=%s source=%s origin=%s result=%s active_scan=no cached=%s",
        result.get("ip"),
        result.get("ip_class"),
        result.get("source"),
        result.get("origin"),
        outcome,
        "yes" if result.get("cached") else "no",
    )


def key_change(name: str, action: str) -> None:
    """화면에서 API 키를 넣거나 지운 일. 서비스 이름과 동작만 남기고 값은 남기지 않는다."""
    _logger.info("key_change service=%s action=%s", name, action)


def scan_start(job: dict) -> None:
    """능동 스캔 시작. job 은 ScanJob.snapshot() 결과."""
    _logger.info(
        "scan_start ip=%s class=%s scope=%s ports=%d%s job=%s origin=active active_scan=yes",
        job.get("ip"),
        job.get("ip_class"),
        job.get("scope"),
        job.get("progress", {}).get("total", 0),
        # 직접 입력한 포트. 숫자·쉼표·붙임표만 있는 정리된 값이다.
        f" port_spec={job['port_spec']}" if job.get("port_spec") else "",
        job.get("job_id"),
    )


def scan_end(job: dict) -> None:
    progress = job.get("progress", {})
    _logger.info(
        "scan_end ip=%s job=%s status=%s probed=%d/%d open=%d origin=active active_scan=yes",
        job.get("ip"),
        job.get("job_id"),
        job.get("status"),
        progress.get("done", 0),
        progress.get("total", 0),
        len(job.get("ports", [])),
    )


def bulk_scan_start(job: dict, ips) -> None:
    """대량 포트 스캔 시작. 무엇을 스캔했는지 나중에 확인할 수 있게 대상 IP 도 100개씩 나눠 남긴다."""
    _logger.info(
        "bulk_scan_start job=%s scope=%s hosts=%d ports=%d private=%d origin=active active_scan=yes",
        job.get("job_id"),
        job.get("scope"),
        job.get("hosts_total", 0),
        job.get("ports", 0),
        job.get("private", 0),
    )
    ips = list(ips)
    for start in range(0, len(ips), 100):
        _logger.info("bulk_scan_targets job=%s ips=%s", job.get("job_id"), ",".join(ips[start : start + 100]))


def bulk_scan_end(job: dict) -> None:
    _logger.info(
        "bulk_scan_end job=%s status=%s hosts=%d/%d open_hosts=%d origin=active active_scan=yes",
        job.get("job_id"),
        job.get("status"),
        job.get("hosts_done", 0),
        job.get("hosts_total", 0),
        job.get("open_hosts", 0),
    )
