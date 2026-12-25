"""기록 파일 관리: 권한(600), 로그 회전, 오래된 캐시 스냅샷 정리.

- ipscope.log · ratelimit.json 은 cache.sqlite 처럼 본인만 읽는다 (새 파일, 기존 파일 모두)
- 로그는 크기 기준으로 회전하고 보관 개수에 상한이 있다
- 캐시는 기본적으로 지우지 않는다. 보관 기간을 켰을 때만 오래된 스냅샷을 지운다
"""
import importlib
import os
import sqlite3
import stat
import subprocess
import sys
import time

import pytest

import audit
import cache as cache_module
import cleanup
import config
import ratelimit
import sources
from conftest import ROOT, TEST_PORT, TEST_TOKEN, FakeResponse
from test_sources import INTERNETDB

DAY = 86400


def mode(path):
    return stat.S_IMODE(os.stat(str(path)).st_mode)


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def passive(n):
    return {"ok": True, "origin": "passive", "cached": False, "fetched_at": "2026-12-13T00:00:00Z", "indicators": [], "data": {"n": n}}


def entry(n):
    return {"ip": f"8.8.8.{n % 250 + 1}", "ip_class": "public", "source": "rdap", "origin": "passive", "ok": True}


@pytest.fixture(autouse=True)
def loose_umask():
    """기본 umask(022)에서도 600 이 되는지 보려고 일부러 느슨하게 둔다."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


# ── (1) 권한 600 ─────────────────────────────────────────────────────
class TestPrivateFiles:
    def test_new_log_file_is_private(self, tmp_path):
        path = tmp_path / "ipscope.log"
        audit.configure(str(path))
        assert not path.exists()  # 첫 기록 때 만든다
        audit.lookup(entry(1))
        assert mode(path) == 0o600 and "ip=8.8.8.2" in path.read_text(encoding="utf-8")

    def test_existing_log_file_is_fixed_and_kept(self, tmp_path):
        path = tmp_path / "ipscope.log"
        path.write_text("old line\n", encoding="utf-8")
        os.chmod(str(path), 0o644)
        audit.configure(str(path))
        assert mode(path) == 0o600  # 기록하기 전에 이미 고쳐진다
        audit.lookup(entry(1))
        assert path.read_text(encoding="utf-8").startswith("old line\n") and mode(path) == 0o600

    def test_existing_rotated_logs_are_fixed(self, tmp_path):
        path = tmp_path / "ipscope.log"
        for name in ("ipscope.log", "ipscope.log.1", "ipscope.log.2", "ipscope.log.bak"):
            (tmp_path / name).write_text("x\n", encoding="utf-8")
            os.chmod(str(tmp_path / name), 0o644)
        audit.configure(str(path))
        assert [mode(tmp_path / f"ipscope.log{suffix}") for suffix in ("", ".1", ".2")] == [0o600] * 3
        assert mode(tmp_path / "ipscope.log.bak") == 0o644  # 이 앱이 만든 파일이 아니면 건드리지 않는다

    def test_app_log_is_private(self, lookup_app, log_file):
        client, headers = lookup_app
        client.post("/api/classify", base_url=f"http://127.0.0.1:{TEST_PORT}", headers=headers, json={"ip": "8.8.8.8"})
        client.post("/api/source/internetdb", base_url=f"http://127.0.0.1:{TEST_PORT}", headers=headers, json={"ip": "8.8.8.8"})
        assert mode(log_file) == 0o600

    def test_new_rate_limit_file_is_private(self, tmp_path):
        path = tmp_path / "ratelimit.json"
        limiter = ratelimit.RateLimiter({"x": ((5, DAY),)}, state_file=str(path))
        assert limiter.acquire("x") == 0
        assert mode(path) == 0o600 and not (tmp_path / "ratelimit.json.tmp").exists()
        assert limiter.acquire("x") == 0 and mode(path) == 0o600

    def test_existing_rate_limit_file_is_fixed_and_still_counted(self, tmp_path):
        path = tmp_path / "ratelimit.json"
        clock = Clock()
        path.write_text('{"x": [%r, %r]}' % (clock.now - 10, clock.now - 5), encoding="utf-8")
        os.chmod(str(path), 0o644)
        limiter = ratelimit.RateLimiter({"x": ((3, DAY),)}, state_file=str(path), wall_clock=clock)
        assert limiter.remaining("x") == 1  # 읽기만 해도 권한이 고쳐진다
        assert mode(path) == 0o600
        assert limiter.acquire("x") == 0 and limiter.acquire("x") > 0 and mode(path) == 0o600

    def test_stale_temp_file_with_loose_mode_does_not_leak(self, tmp_path):
        path = tmp_path / "ratelimit.json"
        (tmp_path / "ratelimit.json.tmp").write_text("junk", encoding="utf-8")
        os.chmod(str(tmp_path / "ratelimit.json.tmp"), 0o644)
        ratelimit.RateLimiter({"x": ((5, DAY),)}, state_file=str(path)).acquire("x")
        assert mode(path) == 0o600

    def test_cache_file_is_still_private(self, tmp_path):
        path = tmp_path / "cache.sqlite"
        cache_module.Cache(str(path), ttl=3600).put("8.8.8.8", "rdap", passive(1))
        assert mode(path) == 0o600


@pytest.fixture()
def lookup_app(app, http):
    http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
    return app.test_client(), {config.TOKEN_HEADER: TEST_TOKEN}


# ── (2) 로그 회전 ────────────────────────────────────────────────────
class TestLogRotation:
    def write(self, count):
        for n in range(count):
            audit.lookup(entry(n))

    def files(self, tmp_path):
        return sorted(p.name for p in tmp_path.iterdir())

    def test_rolls_over_when_size_is_exceeded(self, tmp_path):
        path = tmp_path / "ipscope.log"
        audit.configure(str(path), max_bytes=1000, backup_count=3)
        self.write(12)  # 한 줄이 100바이트를 넘는다
        assert self.files(tmp_path) == ["ipscope.log", "ipscope.log.1"]
        assert path.stat().st_size <= 1000 and (tmp_path / "ipscope.log.1").stat().st_size <= 1000

    def test_backup_count_is_capped_and_oldest_is_dropped(self, tmp_path):
        path = tmp_path / "ipscope.log"
        audit.configure(str(path), max_bytes=500, backup_count=3)
        self.write(200)
        assert self.files(tmp_path) == ["ipscope.log", "ipscope.log.1", "ipscope.log.2", "ipscope.log.3"]
        text = "".join((tmp_path / name).read_text(encoding="utf-8") for name in self.files(tmp_path))
        assert "ip=8.8.8.200 " in text and "ip=8.8.8.1 " not in text  # 최근 것은 남고 가장 오래된 것은 사라졌다

    def test_rotated_files_are_private(self, tmp_path):
        audit.configure(str(tmp_path / "ipscope.log"), max_bytes=500, backup_count=3)
        self.write(200)
        assert [mode(tmp_path / name) for name in self.files(tmp_path)] == [0o600] * 4

    def test_no_line_is_lost_or_split_across_a_rollover(self, tmp_path):
        audit.configure(str(tmp_path / "ipscope.log"), max_bytes=700, backup_count=50)
        self.write(40)
        names = sorted(self.files(tmp_path), key=lambda name: -int(name.rsplit(".", 1)[1]) if name[-1].isdigit() else 1)
        lines = [line for name in names for line in (tmp_path / name).read_text(encoding="utf-8").splitlines()]
        assert len(lines) == 40 and all(" lookup ip=8.8.8." in line and line.endswith("cached=no") for line in lines)
        assert [line.split("ip=")[1].split()[0] for line in lines] == [f"8.8.8.{n + 1}" for n in range(40)]

    def test_rotation_continues_after_restart(self, tmp_path):
        path = tmp_path / "ipscope.log"
        audit.configure(str(path), max_bytes=500, backup_count=2)
        self.write(3)
        audit.configure(str(path), max_bytes=500, backup_count=2)  # 앱을 다시 켠 것과 같다
        self.write(30)
        assert self.files(tmp_path) == ["ipscope.log", "ipscope.log.1", "ipscope.log.2"]

    def test_defaults_come_from_config(self, tmp_path):
        assert type(config.LOG_MAX_BYTES) is int and config.LOG_MAX_BYTES >= 100_000
        assert type(config.LOG_BACKUP_COUNT) is int and 1 <= config.LOG_BACKUP_COUNT <= 50
        audit.configure(str(tmp_path / "ipscope.log"))
        (handler,) = audit._logger.handlers
        assert (handler.maxBytes, handler.backupCount) == (config.LOG_MAX_BYTES, config.LOG_BACKUP_COUNT)

    def test_rotated_logs_and_state_files_are_gitignored(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".gitignore").write_text((ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")
        names = ["ipscope.log", "ipscope.log.1", "ipscope.log.5", "ratelimit.json", "ratelimit.json.tmp", "cache.sqlite", ".env"]
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        result = subprocess.run(["git", "-C", str(repo), "check-ignore", *names], capture_output=True, text=True)
        assert result.stdout.split() == names
        kept = subprocess.run(["git", "-C", str(repo), "check-ignore", "audit.py", ".env.example", "README.md"], capture_output=True, text=True)
        assert kept.stdout.split() == []


# ── (3) 오래된 캐시 스냅샷 정리 ──────────────────────────────────────
@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def cache_path(tmp_path):
    return tmp_path / "cache.sqlite"


def count(path):
    connection = sqlite3.connect(str(path))
    try:
        return connection.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
    finally:
        connection.close()


def fill(store, clock, ages_in_days):
    """지금 시각 기준 N일 전에 만든 스냅샷들을 넣는다 (같은 IP·소스에 쌓인다)."""
    now = clock.now
    for index, age in enumerate(ages_in_days):
        clock.now = now - age * DAY
        assert store.put("8.8.8.8", "rdap", passive(index)) is True
    clock.now = now


class TestCachePrune:
    def test_default_never_deletes(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock)
        assert store.max_age_days == 0
        fill(store, clock, [4000, 400, 40, 4, 0])
        clock.now += 10 * 365 * DAY
        assert store.put("1.1.1.1", "rdap", passive(9)) is True
        assert store.prune() == 0 and store.prune_if_due() == 0 and store.prune(0) == 0 and store.prune(-5) == 0
        assert count(cache_path) == 6
        assert config.CACHE_MAX_AGE_DAYS == 0  # 설정 기본값도 "지우지 않음"

    def test_prune_removes_only_snapshots_older_than_n_days(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock)
        fill(store, clock, [90, 31, 30.5, 29.5, 1, 0])
        assert store.stats(30) == {"total": 6, "older": 3}
        assert store.prune(30) == 3
        assert [item["result"]["data"]["n"] for item in store.history("8.8.8.8", "rdap")] == [3, 4, 5]
        assert store.prune(30) == 0 and store.stats() == {"total": 3, "older": 0}

    def test_snapshots_still_accumulate_within_the_window(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock, max_age_days=30)
        for n in range(5):
            store.put("8.8.8.8", "rdap", passive(n))
            clock.now += DAY
        assert count(cache_path) == 5  # 덮어쓰지 않고 쌓인다
        assert store.get("8.8.8.8", "rdap") is None  # TTL 은 그대로 1시간

    def test_fresh_cache_still_hits_after_prune(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=6 * 3600, clock=clock)
        fill(store, clock, [60, 0])
        assert store.prune(30) == 1
        assert store.get("8.8.8.8", "rdap")["data"] == {"n": 1}

    def test_automatic_prune_runs_on_put_at_most_once_per_interval(self, cache_path, clock):
        plain = cache_module.Cache(str(cache_path), ttl=3600, clock=clock)
        fill(plain, clock, [50, 40])
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock, max_age_days=30, prune_interval=3600)
        store.put("1.1.1.1", "rdap", passive(1))
        assert count(cache_path) == 1  # 오래된 둘이 지워졌다
        fill(plain, clock, [45])
        store.put("1.1.1.1", "rdap", passive(2))
        assert count(cache_path) == 3  # 간격 안에서는 다시 정리하지 않는다
        clock.now += 3600
        store.put("1.1.1.1", "rdap", passive(3))
        assert count(cache_path) == 3 and plain.stats(30)["older"] == 0

    def test_deleted_data_does_not_remain_in_the_file(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock)
        now = clock.now
        clock.now = now - 60 * DAY
        for n in range(200):
            store.put(f"203.0.113.{n}", "rdap", passive(f"OLD-MARKER-{n}"))
        clock.now = now
        store.put("8.8.8.8", "rdap", passive("NEW-MARKER"))
        size = cache_path.stat().st_size
        assert store.prune(30) == 200
        raw = cache_path.read_bytes()
        assert b"OLD-MARKER" not in raw and b"203.0.113." not in raw and b"NEW-MARKER" in raw
        assert cache_path.stat().st_size < size and mode(cache_path) == 0o600

    def test_prune_never_raises_and_does_not_create_files(self, tmp_path, clock):
        missing = tmp_path / "none.sqlite"
        store = cache_module.Cache(str(missing), ttl=3600, clock=clock, max_age_days=30)
        assert store.prune() == 0 and store.prune_if_due() == 0 and store.stats(30) == {"total": 0, "older": 0}
        assert not missing.exists()
        broken = tmp_path / "broken.sqlite"
        broken.write_bytes(b"not a database" * 20)
        store = cache_module.Cache(str(broken), ttl=3600, clock=clock, max_age_days=30)
        assert store.prune() == 0 and store.stats(30) is None
        assert broken.read_bytes() == b"not a database" * 20

    @pytest.mark.parametrize("value", [-1, 1.5, "30", None, True])
    def test_bad_max_age_means_off(self, cache_path, clock, value):
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock, max_age_days=value)
        assert store.max_age_days == 0

    def test_active_results_are_still_refused(self, cache_path, clock):
        store = cache_module.Cache(str(cache_path), ttl=3600, clock=clock, max_age_days=30)
        assert store.put("8.8.8.8", "portscan", {"ok": True, "origin": "active", "data": []}) is False


class TestPruneSetting:
    def reload_config(self, monkeypatch, value):
        monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
        if value is None:
            monkeypatch.delenv("IPSCOPE_CACHE_MAX_AGE_DAYS", raising=False)
        else:
            monkeypatch.setenv("IPSCOPE_CACHE_MAX_AGE_DAYS", value)
        saved = dict(config.__dict__)
        try:
            return importlib.reload(config).CACHE_MAX_AGE_DAYS
        finally:
            config.__dict__.update(saved)

    @pytest.mark.parametrize("value,expected", [(None, 0), ("", 0), ("0", 0), ("30", 30), (" 7 ", 7), ("-3", 0), ("abc", 0), ("1.5", 0)])
    def test_env_value(self, monkeypatch, value, expected):
        assert self.reload_config(monkeypatch, value) == expected

    def test_app_prunes_at_startup_only_when_enabled(self, monkeypatch, tmp_path, log_file):
        from app import create_app

        path = tmp_path / "default.sqlite"
        real = Clock(time.time())
        fill(cache_module.Cache(str(path), ttl=3600, clock=real), real, [100, 50, 1])
        monkeypatch.setattr(config, "CACHE_FILE", str(path))
        create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file))
        assert count(path) == 3  # 기본값: 지우지 않는다
        monkeypatch.setattr(config, "CACHE_MAX_AGE_DAYS", 30)
        application = create_app(port=TEST_PORT, token=TEST_TOKEN, log_file=str(log_file))
        assert count(path) == 1 and application.extensions["ipscope_cache"].max_age_days == 30

    def test_no_api_endpoint_deletes_cache(self, call, app):
        rules = {(rule.rule, method) for rule in app.url_map.iter_rules() for method in rule.methods}
        assert not any("prune" in rule or "cleanup" in rule or "cache" in rule for rule, _ in rules)
        assert call("DELETE", "/api/cache").status_code == 404
        assert call("POST", "/api/cleanup", json={"days": 1}).status_code == 404


class TestCleanupCommand:
    @pytest.fixture()
    def filled(self, cache_path, clock):
        fill(cache_module.Cache(str(cache_path), ttl=3600, clock=clock), clock, [90, 45, 10, 0])
        return cache_path

    def test_days_deletes_and_reports(self, filled, clock, capsys):
        assert cleanup.main(["--days", "30"], path=str(filled), clock=clock) == 0
        assert "2개를 삭제" in capsys.readouterr().out and count(filled) == 2

    def test_dry_run_deletes_nothing(self, filled, clock, capsys):
        assert cleanup.main(["--days", "30", "--dry-run"], path=str(filled), clock=clock) == 0
        out = capsys.readouterr().out
        assert "2개" in out and "전체 4개" in out and "지우지 않았습니다" in out and count(filled) == 4

    def test_without_days_and_without_setting_refuses(self, filled, clock, capsys):
        assert config.CACHE_MAX_AGE_DAYS == 0
        assert cleanup.main([], path=str(filled), clock=clock) == 2
        assert "아무것도 지우지 않았습니다" in capsys.readouterr().out and count(filled) == 4

    def test_without_days_uses_the_setting(self, filled, clock, monkeypatch):
        monkeypatch.setattr(config, "CACHE_MAX_AGE_DAYS", 60)
        assert cleanup.main([], path=str(filled), clock=clock) == 0 and count(filled) == 3

    @pytest.mark.parametrize("value", ["0", "-1", "abc", "1.5"])
    def test_bad_days_is_rejected(self, filled, clock, value):
        with pytest.raises(SystemExit) as stop:
            cleanup.main(["--days", value], path=str(filled), clock=clock)
        assert stop.value.code == 2 and count(filled) == 4

    def test_missing_file_is_not_created(self, tmp_path, capsys):
        path = tmp_path / "none.sqlite"
        assert cleanup.main(["--days", "30"], path=str(path)) == 0
        assert "캐시 파일이 없습니다" in capsys.readouterr().out and not path.exists()

    def test_broken_file_is_an_error(self, tmp_path, capsys):
        path = tmp_path / "broken.sqlite"
        path.write_bytes(b"not a database" * 20)
        assert cleanup.main(["--days", "30"], path=str(path)) == 1

    def test_output_has_counts_only(self, filled, clock, capsys):
        cleanup.main(["--days", "30"], path=str(filled), clock=clock)
        assert "8.8.8.8" not in capsys.readouterr().out  # 조회한 IP는 출력하지 않는다

    def test_runs_as_a_module(self, filled, tmp_path):
        # 실제 설정 파일 대신 임시 캐시를 가리키게 해서 python -m cleanup 으로 실행해 본다.
        code = "import sys, config, cleanup; config.CACHE_FILE = sys.argv[1]; sys.exit(cleanup.main(['--days', '100000', '--dry-run']))"
        result = subprocess.run([sys.executable, "-c", code, str(filled)], cwd=str(ROOT), capture_output=True, text=True, timeout=60)
        assert result.returncode == 0 and "지우지 않았습니다" in result.stdout
        usage = subprocess.run([sys.executable, "-m", "cleanup", "--help"], cwd=str(ROOT), capture_output=True, text=True, timeout=60)
        assert usage.returncode == 0 and "--days" in usage.stdout and "--dry-run" in usage.stdout

    def test_command_makes_no_network_or_scan_call(self):
        source = (ROOT / "cleanup.py").read_text(encoding="utf-8")
        for word in ("requests", "socket", "sources", "scanner", "urllib"):
            assert f"import {word}" not in source and f"from {word}" not in source
