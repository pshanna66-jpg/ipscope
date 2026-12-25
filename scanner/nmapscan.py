"""nmap 연동 (스펙 10장 4단계): 서비스 버전 확인(-sV) + 전체 포트.

- nmap 이 설치돼 있을 때만 쓴다. 없으면 스캔 범위 목록에 나오지 않는다.
- 능동 스캔이다. 기존 포트 스캔과 같은 관문(ScanManager.start: IP 검증·분류, confirm 확인,
  동시 1개 제한)을 거친 작업만 여기로 온다.
- 명령은 인자 목록으로 실행한다(셸을 거치지 않는다). 대상은 security.parse_ip 를 통과한
  IP 문자열만 들어가고, 옵션은 config 상수다.
- 결과 문자열(서비스·제품·버전)은 대상 서버가 정한 값이다. 제어문자를 빼고 길이를 제한해 넘긴다.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
from typing import Callable, List, Optional
from xml.etree import ElementTree

import config
from scanner.tlscert import clean

_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_PROGRESS_RE = re.compile(r'<taskprogress\b[^>]*\btask="([^"]*)"[^>]*\bpercent="([0-9.]+)"')


class NmapError(Exception):
    """직접 구성한 짧은 사유만 담는다 (화면에 그대로 나간다)."""


class NmapCancelled(Exception):
    """사용자가 취소했다."""


def find() -> Optional[str]:
    """설치된 nmap 실행 파일의 경로. 없으면 None."""
    return shutil.which(config.NMAP_BINARY)


def command(path: str, ip: str) -> List[str]:
    args = [path, *config.NMAP_ARGS, "-oX", "-", "--stats-every", config.NMAP_STATS_EVERY]
    if ":" in ip:
        args.append("-6")
    args.append(ip)
    return args


def parse_xml(text: str) -> List[dict]:
    """nmap XML(-oX) 에서 열린 TCP 포트를 스펙 4.2.5 형식으로 뽑는다."""
    if "<!ENTITY" in text:
        raise NmapError("nmap 결과를 읽을 수 없음")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        raise NmapError("nmap 결과를 읽을 수 없음") from None

    hosts = root.find("runstats/hosts")
    if root.find("host") is None and hosts is not None and hosts.get("up") == "0":
        raise NmapError("대상이 nmap 호스트 탐지에 응답하지 않음")

    entries = {}
    for port in root.iterfind("host/ports/port"):
        state = port.find("state")
        if port.get("protocol") != "tcp" or state is None or state.get("state") != "open":
            continue
        try:
            number = int(port.get("portid", ""))
        except ValueError:
            continue
        if not 0 < number < 65536:
            continue
        service = port.find("service")
        name = banner = None
        if service is not None:
            name = clean(service.get("name"), limit=40)
            if service.get("tunnel") == "ssl" and name:
                name = "https" if name == "http" else f"ssl/{name}"
            extra = clean(service.get("extrainfo"), limit=128)
            parts = [clean(service.get("product"), limit=128), clean(service.get("version"), limit=64)]
            parts.append(f"({extra})" if extra else None)
            banner = " ".join(part for part in parts if part) or None
        entries[number] = {
            "port": number, "service": name, "latency_ms": None, "banner": banner, "tls": None, "ssh": None,
        }
    return [entries[number] for number in sorted(entries)]


def run(
    path: str,
    ip: str,
    cancel_event: threading.Event,
    on_progress: Optional[Callable[[str, float], None]] = None,
    popen: Callable = subprocess.Popen,
    timeout: Optional[float] = None,
) -> List[dict]:
    """nmap 을 실행하고 열린 포트 목록을 돌려준다.

    취소되면 NmapCancelled, 그 밖의 실패는 NmapError. on_progress(작업 이름, 퍼센트).
    """
    timeout = config.NMAP_TIMEOUT if timeout is None else timeout
    try:
        process = popen(
            command(path, ip),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        raise NmapError("nmap 을 실행할 수 없음") from None

    finished = threading.Event()
    timed_out = threading.Event()

    def stop() -> None:
        try:
            process.terminate()
        except OSError:
            pass

    def watch() -> None:
        # 취소·시간 초과를 지켜보다가 프로세스를 끝낸다.
        waited = 0.0
        while not finished.wait(0.1):
            waited += 0.1
            if cancel_event.is_set():
                return stop()
            if waited >= timeout:
                timed_out.set()
                return stop()

    watcher = threading.Thread(target=watch, name="ipscope-nmap-watch", daemon=True)
    watcher.start()
    chunks, size = [], 0
    try:
        for line in process.stdout:
            size += len(line)
            if size > _MAX_OUTPUT_BYTES:
                stop()
                raise NmapError("nmap 출력이 너무 큼")
            chunks.append(line)
            if on_progress is not None:
                match = _PROGRESS_RE.search(line)
                if match:
                    try:
                        on_progress(match.group(1), float(match.group(2)))
                    except ValueError:
                        pass
        code = process.wait()
    finally:
        finished.set()
        watcher.join(timeout=1)
        stop()

    if cancel_event.is_set():
        raise NmapCancelled()
    if timed_out.is_set():
        raise NmapError("nmap 시간 초과")
    if code != 0:
        raise NmapError(f"nmap 실행 실패 (종료 코드 {code})")
    return parse_xml("".join(chunks))
