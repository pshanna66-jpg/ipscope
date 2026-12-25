"""소스별 요청 한도 지키기 (스펙 4.1 각 소스의 rate limit, 10장 4단계 다중 IP 일괄 조회).

"기간(초) 안에 최대 몇 번"을 소스마다 세는 슬라이딩 윈도. 한도를 넘는 호출은 내보내지 않고
"몇 초 뒤에 다시 시도"를 알려 준다. 서버 쪽에서 세므로 화면이 어떤 순서로 요청하든 지켜진다.
캐시에서 꺼낸 결과는 외부 호출이 아니므로 세지 않는다.

한 소스에 한도를 여러 개 걸 수 있다(예: 분당 4회이면서 하루 500회). 전부 통과해야 호출된다.
기간이 긴 한도(하루 단위)는 앱을 껐다 켜도 이어서 세야 하므로, state_file 을 주면 호출 시각을
그 파일에 남긴다. 파일에는 소스 이름과 시각만 들어간다(조회한 IP·키는 들어가지 않는다).
"""
from __future__ import annotations

import collections
import json
import math
import os
import threading
import time
from typing import Callable, Dict, List, Mapping, Optional, Tuple

# 이 기간(초) 이상인 한도는 벽시계 시각으로 세고 파일에 남긴다.
PERSIST_MIN_PERIOD = 3600


def windows(limit) -> List[Tuple[int, float]]:
    """한도 설정값 하나를 [(횟수, 기간 초), ...] 로 편다. (횟수, 기간) 하나만 적어도 된다."""
    if len(limit) == 2 and not isinstance(limit[0], (tuple, list)):
        return [(int(limit[0]), limit[1])]
    return [(int(count), period) for count, period in limit]


class RateLimiter:
    def __init__(
        self,
        limits: Mapping[str, object],
        clock: Callable[[], float] = time.monotonic,
        state_file: Optional[str] = None,
        wall_clock: Callable[[], float] = time.time,
    ):
        self.limits = dict(limits)
        self.state_file = state_file
        self._clock = clock
        self._wall_clock = wall_clock
        self._lock = threading.Lock()
        self._calls: Dict[str, collections.deque] = {}  # 짧은 한도용 (clock 기준, 메모리)
        self._long: Dict[str, List[float]] = {}  # 긴 한도용 (wall_clock 기준, 파일에 남김)
        self._loaded = False

    def acquire(self, name: str) -> int:
        """호출해도 되면 0 을 돌려주고 한 번으로 센다. 안 되면 기다려야 할 초(1 이상)를 돌려준다."""
        limit = self.limits.get(name)
        if limit is None:
            return 0
        short = [w for w in windows(limit) if w[1] < PERSIST_MIN_PERIOD]
        long = [w for w in windows(limit) if w[1] >= PERSIST_MIN_PERIOD]
        with self._lock:
            now = self._clock()
            calls = self._calls.setdefault(name, collections.deque())
            longest_short = max((period for _, period in short), default=0)
            while calls and now - calls[0] >= longest_short:
                calls.popleft()
            wait = 0
            for count, period in short:
                inside = [stamp for stamp in calls if now - stamp < period]
                if len(inside) >= count:
                    wait = max(wait, math.ceil(period - (now - inside[-count])))

            wall = 0.0
            stamps: List[float] = []
            if long:
                self._load()
                wall = self._wall_clock()
                longest = max(period for _, period in long)
                # 시계가 뒤로 가서 "미래"가 된 기록은 지금 시각으로 당겨서 계속 센다(한도를 넘지 않는 쪽).
                stamps = sorted(min(stamp, wall) for stamp in self._long.get(name, []) if wall - stamp < longest)
                self._long[name] = stamps
                for count, period in long:
                    inside = [stamp for stamp in stamps if wall - stamp < period]
                    if len(inside) >= count:
                        wait = max(wait, math.ceil(period - (wall - inside[-count])))
            if wait > 0:
                return max(1, wait)

            if short:
                calls.append(now)
            if long:
                stamps.append(wall)
                self._save()
            return 0

    def remaining(self, name: str) -> Optional[int]:
        """긴 한도(하루 단위) 중 가장 빠듯한 것의 남은 횟수. 긴 한도가 없으면 None."""
        limit = self.limits.get(name)
        long = [w for w in windows(limit) if w[1] >= PERSIST_MIN_PERIOD] if limit is not None else []
        if not long:
            return None
        with self._lock:
            self._load()
            wall = self._wall_clock()
            stamps = self._long.get(name, [])
            return max(0, min(count - sum(1 for s in stamps if wall - s < period) for count, period in long))

    def capacity(self, name: str) -> Optional[int]:
        """긴 한도(하루 단위) 중 가장 작은 횟수 — remaining() 의 분모. 긴 한도가 없으면 None."""
        limit = self.limits.get(name)
        long = [count for count, period in windows(limit) if period >= PERSIST_MIN_PERIOD] if limit is not None else []
        return min(long) if long else None

    # 파일이 없거나 깨졌으면 빈 상태로 시작한다. 한도 파일 때문에 조회가 죽으면 안 된다.
    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.state_file:
            return
        try:
            os.chmod(self.state_file, 0o600)  # 예전에 다른 권한으로 만들어진 파일도 본인만 읽게 고친다
        except OSError:
            pass
        try:
            with open(self.state_file, encoding="utf-8") as handle:
                stored = json.load(handle)
        except (OSError, ValueError):
            return
        if not isinstance(stored, dict):
            return
        for name, stamps in stored.items():
            if name in self.limits and isinstance(stamps, list):
                self._long[name] = [float(s) for s in stamps if type(s) in (int, float)]

    def _save(self) -> None:
        if not self.state_file:
            return
        temporary = f"{self.state_file}.tmp"
        try:
            # 처음부터 본인만 읽게(600) 만든다. 조회 시각이 남는 파일이다.
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(self._long, handle)
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.state_file)
        except OSError:
            pass
