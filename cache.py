"""패시브 소스 결과의 SQLite 캐시 (스펙 8장, 13.2 규칙 2).

- cache 테이블: (ip, source, origin, result_json, ts, last_ts). 외부 API 호출 횟수를 아끼는 용도.
  ts 는 그 내용을 처음 본 시각, last_ts 는 마지막으로 같은 내용임을 확인한 시각이다
  (스펙 13.7 observations 의 first_seen / last_seen 방향).
- **내용이 달라졌을 때만 새 행을 쌓는다.** 새로 받은 결과의 data 가 가장 최근 스냅샷과 같으면
  그 행의 last_ts(와 결과의 fetched_at)만 갱신한다. 다르면 새 행으로 넣고 이전 행은 그대로 둔다.
  TTL 이 지난 행도 남는다. 읽을 때 "가장 최근 행의 last_ts 가 TTL 안인가"만 본다.
- hosts 테이블: (ip, first_ts, last_ts). 최근 조회 목록이 cache 전체를 훑지 않게 IP 마다 한 줄을 둔다.
- 형식 버전은 PRAGMA user_version 에 적는다(지금 2). 예전 형식(last_ts·hosts 없음) 파일은 처음 열 때
  자동으로 올린다. 올리기 전에 원본을 "<파일>.v1.bak"(600)으로 복사해 두고, 기존 행은 지우지 않는다.
- 행을 지우는 곳은 prune() 하나뿐이다. 사용자가 보관 기간(max_age_days)을 켰을 때만,
  그보다 오래된 스냅샷을 통째로 지운다. 기본값 0 은 아무것도 지우지 않는다.
- 능동 스캔 결과는 넣지 않는다(항상 실시간). origin 이 passive 인 성공 결과만 받는다.
- 캐시가 고장 나도 조회는 계속돼야 하므로, get/put 은 예외를 내지 않는다.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Callable, List, Mapping, Optional

PASSIVE = "passive"

SCHEMA_VERSION = 2
BACKUP_SUFFIX = ".v1.bak"  # 형식을 올리기 전에 남기는 원본 복사본

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT NOT NULL,
    source      TEXT NOT NULL,
    origin      TEXT NOT NULL,
    result_json TEXT NOT NULL,
    ts          REAL NOT NULL,
    last_ts     REAL
);
CREATE INDEX IF NOT EXISTS cache_lookup ON cache (ip, source, ts);
CREATE TABLE IF NOT EXISTS hosts (
    ip       TEXT PRIMARY KEY,
    first_ts REAL NOT NULL,
    last_ts  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS hosts_recent ON hosts (last_ts);
"""

# 가장 최근 스냅샷을 고르는 순서. last_ts 가 비어 있는 행(예전 형식이 넣은 행)은 ts 로 본다.
_SEEN = "COALESCE(last_ts, ts)"
_LATEST = f"ORDER BY {_SEEN} DESC, id DESC LIMIT 1"
# IP 한 줄을 넣거나 고친다. 다시 넣으면 rowid 가 새로 붙어, 같은 시각이면 나중에 쓴 IP 가 앞에 온다.
_TOUCH_HOST = (
    "INSERT OR REPLACE INTO hosts (ip, first_ts, last_ts) VALUES ("
    "?1, COALESCE((SELECT first_ts FROM hosts WHERE ip = ?1), ?2), "
    "MAX(COALESCE((SELECT last_ts FROM hosts WHERE ip = ?1), ?2), ?2))"
)


def _same_data(stored_json: str, payload: str) -> bool:
    try:
        return json.loads(stored_json).get("data") == json.loads(payload).get("data")
    except (ValueError, AttributeError):
        return False


class Cache:
    def __init__(
        self,
        path: str,
        ttl: float,
        ttl_by_source: Optional[Mapping[str, float]] = None,
        clock: Callable[[], float] = time.time,
        max_age_days: int = 0,
        prune_interval: float = 3600,
    ):
        self.max_age_days = max_age_days if type(max_age_days) is int and max_age_days > 0 else 0
        self.prune_interval = prune_interval
        self._last_prune: Optional[float] = None
        self.path = path
        self.ttl = ttl
        self.ttl_by_source = dict(ttl_by_source or {})
        self._clock = clock
        self._lock = threading.Lock()
        self._ready = False

    def ttl_for(self, source: str) -> float:
        return self.ttl_by_source.get(source, self.ttl)

    # 요청마다 연결을 새로 연다. Flask 는 요청을 여러 스레드에서 처리하는데,
    # sqlite3 연결은 스레드 사이에 공유할 수 없기 때문이다. 파일은 처음 쓸 때 만든다.
    # 실행 중에 파일이 지워져도, 다음에 열 때 파일(600)과 테이블을 다시 만든다.
    def _connect(self) -> sqlite3.Connection:
        missing = not os.path.exists(self.path)
        if missing:
            # 처음부터 본인만 읽게(600) 만든다. 조사한 IP 목록이 들어가는 파일이다.
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
        connection = sqlite3.connect(self.path, timeout=5)
        if missing or not self._ready:
            try:
                self._prepare(connection)
            except BaseException:
                connection.close()
                raise
            try:
                os.chmod(self.path, 0o600)  # 예전에 다른 권한으로 만들어진 파일도 고친다
            except OSError:
                pass
            self._ready = True
        return connection

    def _prepare(self, connection: sqlite3.Connection) -> None:
        """테이블을 만들고, 예전 형식 파일이면 백업한 뒤 지금 형식으로 올린다. 기존 행은 지우지 않는다."""
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        columns = [row[1] for row in connection.execute("PRAGMA table_info(cache)")]
        upgraded = False
        if columns and "last_ts" not in columns:
            if connection.execute("SELECT COUNT(*) FROM cache").fetchone()[0]:
                self._backup(connection)  # 실패하면 예외 — 백업 없이는 형식을 바꾸지 않는다
            connection.execute("ALTER TABLE cache ADD COLUMN last_ts REAL")
            upgraded = True
        connection.executescript(_SCHEMA)
        with connection:
            # 예전 형식의 앱이 넣은 행은 last_ts 가 비어 있다. 처음 본 시각으로 채운다.
            filled = connection.execute("UPDATE cache SET last_ts = ts WHERE last_ts IS NULL").rowcount
            if upgraded or filled or version < SCHEMA_VERSION:
                connection.execute(
                    "INSERT OR REPLACE INTO hosts (ip, first_ts, last_ts) "
                    "SELECT ip, MIN(ts), MAX(last_ts) FROM cache GROUP BY ip ORDER BY MAX(last_ts), MAX(id)"
                )
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _backup(self, connection: sqlite3.Connection) -> None:
        """형식을 올리기 전의 원본을 옆에 복사해 둔다(600). 이미 있으면 덮어쓰지 않는다."""
        target = self.path + BACKUP_SUFFIX
        if os.path.exists(target):
            return
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        copy = sqlite3.connect(target)
        try:
            connection.backup(copy)
        finally:
            copy.close()
        os.chmod(target, 0o600)

    def get(self, ip: str, source: str) -> Optional[dict]:
        """TTL 안의 가장 최근 스냅샷. 없으면 None. cached=True 를 붙여 돌려준다."""
        ttl = self.ttl_for(source)
        if ttl <= 0:
            return None
        try:
            with self._lock:
                connection = self._connect()
                try:
                    row = connection.execute(
                        f"SELECT result_json, {_SEEN} FROM cache WHERE ip = ? AND source = ? {_LATEST}",
                        (ip, source),
                    ).fetchone()
                finally:
                    connection.close()
            if row is None:
                return None
            age = self._clock() - row[1]  # 마지막으로 확인한 시각 기준
            if not 0 <= age < ttl:
                return None
            result = json.loads(row[0])
        except (sqlite3.Error, OSError, ValueError):
            return None
        if not isinstance(result, dict) or result.get("ok") is not True:
            return None
        result["cached"] = True
        return result

    def put(self, ip: str, source: str, result: dict, at: Optional[float] = None) -> bool:
        """성공한 패시브 결과를 저장한다. 저장했으면(또는 이미 같은 내용이 있으면) True.

        data 가 가장 최근 스냅샷과 같으면 새 행을 만들지 않고 그 행의 last_ts 와 결과(fetched_at)만
        갱신한다. 다르면 새 스냅샷을 쌓는다. 실패·생략 결과와 능동(origin != passive) 결과는 저장하지 않는다.

        at: 이 결과의 "확인 시각"을 지금이 아닌 값으로 둘 때 쓴다(일부만 다시 물은 결과가 나머지의
        유효 시간을 늘리지 않게). 이때 같은 내용이면 아무것도 고치지 않는다.
        """
        if result.get("ok") is not True or result.get("origin") != PASSIVE:
            return False
        stored = dict(result, cached=False)
        try:
            payload = json.dumps(stored, ensure_ascii=False)
            now = self._clock() if at is None else at
            with self._lock:
                connection = self._connect()
                try:
                    with connection:
                        row = connection.execute(
                            f"SELECT id, result_json FROM cache WHERE ip = ? AND source = ? {_LATEST}", (ip, source)
                        ).fetchone()
                        if row is not None and _same_data(row[1], payload):
                            if at is None:
                                connection.execute(
                                    "UPDATE cache SET last_ts = ?, result_json = ? WHERE id = ?", (now, payload, row[0])
                                )
                        else:
                            connection.execute(
                                "INSERT INTO cache (ip, source, origin, result_json, ts, last_ts) VALUES (?, ?, ?, ?, ?, ?)",
                                (ip, source, PASSIVE, payload, now, now),
                            )
                        connection.execute(_TOUCH_HOST, (ip, now))
                finally:
                    connection.close()
        except (sqlite3.Error, OSError, TypeError, ValueError):
            return False
        self.prune_if_due()
        return True

    # ── 오래된 스냅샷 정리 (선택) ─────────────────────────────────────
    def stats(self, max_age_days: Optional[int] = None) -> Optional[dict]:
        """{"total": 전체 스냅샷 수, "older": max_age_days 보다 오래된 수}. 읽지 못하면 None.

        캐시 파일이 없으면 만들지 않고 0 으로 답한다.
        """
        if not os.path.exists(self.path):
            return {"total": 0, "older": 0}
        try:
            with self._lock:
                connection = self._connect()
                try:
                    total = connection.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
                    older = 0
                    if type(max_age_days) is int and max_age_days > 0:
                        older = connection.execute(
                            f"SELECT COUNT(*) FROM cache WHERE {_SEEN} < ?", (self._cutoff(max_age_days),)
                        ).fetchone()[0]
                finally:
                    connection.close()
        except (sqlite3.Error, OSError):
            return None
        return {"total": total, "older": older}

    def _cutoff(self, max_age_days: int) -> float:
        return self._clock() - max_age_days * 86400

    def prune(self, max_age_days: Optional[int] = None) -> int:
        """max_age_days 일보다 오래된 스냅샷을 지우고 지운 개수를 돌려준다. 예외를 내지 않는다.

        "오래됨"은 마지막으로 확인한 시각(last_ts) 기준이다. 스냅샷이 하나도 남지 않은 IP 는 hosts 에서도 뺀다.

        인자를 생략하면 설정된 보관 기간을 쓴다. 0 이하(기본값)면 아무것도 지우지 않는다.
        지운 내용이 파일의 빈 공간에 남지 않도록 secure_delete 를 켜고, 지운 뒤 파일을 줄인다.
        """
        days = self.max_age_days if max_age_days is None else max_age_days
        self._last_prune = self._clock()
        if type(days) is not int or days <= 0 or not os.path.exists(self.path):
            return 0
        try:
            with self._lock:
                connection = self._connect()
                try:
                    connection.execute("PRAGMA secure_delete = ON")
                    with connection:
                        deleted = connection.execute(
                            f"DELETE FROM cache WHERE {_SEEN} < ?", (self._cutoff(days),)
                        ).rowcount
                        if deleted:
                            connection.execute("DELETE FROM hosts WHERE ip NOT IN (SELECT ip FROM cache)")
                    if deleted:
                        connection.isolation_level = None  # VACUUM 은 트랜잭션 밖에서만 된다
                        connection.execute("VACUUM")
                finally:
                    connection.close()
        except (sqlite3.Error, OSError):
            return 0
        return max(0, deleted)

    def prune_if_due(self) -> int:
        """보관 기간이 켜져 있고, 마지막 정리 뒤 prune_interval 이 지났으면 정리한다."""
        if self.max_age_days <= 0:
            return 0
        now = self._clock()
        if self._last_prune is not None and 0 <= now - self._last_prune < self.prune_interval:
            return 0
        return self.prune()

    # ── 읽기 전용 조회: 최근 조회 목록, 직전 스냅샷 (스펙 13.7 변경 추적의 재료) ──
    def latest(self, ip: str, source: str) -> Optional[dict]:
        """TTL 과 무관하게 가장 최근 스냅샷(성공 결과). 없거나 읽지 못하면 None.

        새로 받아 온 결과와 비교할 "직전 스냅샷"을 얻는 데 쓴다. 파일이 없으면 만들지 않는다.
        """
        if not os.path.exists(self.path):
            return None
        try:
            with self._lock:
                connection = self._connect()
                try:
                    row = connection.execute(
                        f"SELECT result_json FROM cache WHERE ip = ? AND source = ? {_LATEST}", (ip, source)
                    ).fetchone()
                finally:
                    connection.close()
            result = json.loads(row[0]) if row else None
        except (sqlite3.Error, OSError, ValueError):
            return None
        return result if isinstance(result, dict) and result.get("ok") is True else None

    def checked_at(self, ip: str, source: str) -> Optional[float]:
        """가장 최근 스냅샷을 마지막으로 확인한 시각. 없거나 읽지 못하면 None."""
        if not os.path.exists(self.path):
            return None
        try:
            with self._lock:
                connection = self._connect()
                try:
                    row = connection.execute(
                        f"SELECT {_SEEN} FROM cache WHERE ip = ? AND source = ? {_LATEST}", (ip, source)
                    ).fetchone()
                finally:
                    connection.close()
        except (sqlite3.Error, OSError):
            return None
        return row[0] if row else None

    def recent(self, limit: int) -> Optional[List[dict]]:
        """최근에 조회한 IP 를 최신순으로 limit 개까지: [{"ip", "ts", "sources": {소스: 최신 스냅샷}}].

        읽지 못하면 None. 아무것도 쓰지 않는다 — 파일이 없으면 만들지 않고 빈 목록을 준다.
        """
        if type(limit) is not int or limit <= 0 or not os.path.exists(self.path):
            return []
        try:
            with self._lock:
                connection = self._connect()
                try:
                    # hosts 의 last_ts 색인만 읽는다 — cache 전체를 훑지 않는다.
                    heads = connection.execute(
                        "SELECT ip, last_ts FROM hosts ORDER BY last_ts DESC, rowid DESC LIMIT ?", (limit,)
                    ).fetchall()
                    items = []
                    for ip, last in heads:
                        rows = connection.execute(
                            "SELECT source, result_json FROM cache WHERE id IN "
                            "(SELECT MAX(id) FROM cache WHERE ip = ? GROUP BY source)",
                            (ip,),
                        ).fetchall()
                        snapshots = {}
                        for source, text in rows:
                            try:
                                result = json.loads(text)
                            except ValueError:
                                continue
                            if isinstance(result, dict) and result.get("ok") is True:
                                snapshots[source] = result
                        items.append({"ip": ip, "ts": last, "sources": snapshots})
                finally:
                    connection.close()
        except (sqlite3.Error, OSError):
            return None
        return items

    def history(self, ip: str, source: str) -> List[dict]:
        """이 IP·소스의 모든 스냅샷(오래된 것부터). TTL 과 무관하게 전부 돌려준다.

        ts 는 그 내용을 처음 본 시각, last_ts 는 마지막으로 같은 내용임을 확인한 시각이다.
        """
        try:
            with self._lock:
                connection = self._connect()
                try:
                    rows = connection.execute(
                        f"SELECT result_json, ts, {_SEEN} FROM cache WHERE ip = ? AND source = ? ORDER BY ts, id",
                        (ip, source),
                    ).fetchall()
                finally:
                    connection.close()
            return [{"ts": ts, "last_ts": last, "result": json.loads(text)} for text, ts, last in rows]
        except (sqlite3.Error, OSError, ValueError):
            return []
