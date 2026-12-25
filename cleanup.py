"""오래된 캐시 스냅샷을 직접 정리하는 명령.

    python -m cleanup --days 30            30일보다 오래된 스냅샷 삭제
    python -m cleanup --days 30 --dry-run  지우지 않고 몇 개가 해당되는지만 확인
    python -m cleanup                      .env 의 IPSCOPE_CACHE_MAX_AGE_DAYS 기준으로 삭제

캐시(cache.sqlite)의 스냅샷만 지운다. 로그(ipscope.log)는 크기 기준 회전으로 따로 관리된다.
지운 스냅샷은 되돌릴 수 없다. 네트워크로는 아무것도 보내지 않는다.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Optional, Sequence

import cache as cache_module
import config


def _days(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("일수는 1 이상의 정수여야 합니다") from None
    if value < 1:
        raise argparse.ArgumentTypeError("일수는 1 이상의 정수여야 합니다")
    return value


def main(argv: Optional[Sequence[str]] = None, path: Optional[str] = None, clock=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m cleanup", description="오래된 캐시 스냅샷을 삭제합니다.")
    parser.add_argument("--days", type=_days, help="이 일수보다 오래된 스냅샷을 삭제 (생략하면 .env 의 IPSCOPE_CACHE_MAX_AGE_DAYS)")
    parser.add_argument("--dry-run", action="store_true", help="지우지 않고 해당 개수만 표시")
    args = parser.parse_args(argv)

    days = args.days or config.CACHE_MAX_AGE_DAYS
    if days <= 0:
        print("보관 기간이 정해지지 않았습니다. --days N 을 주거나 .env 에 IPSCOPE_CACHE_MAX_AGE_DAYS 를 설정하세요.")
        print("아무것도 지우지 않았습니다.")
        return 2

    path = path or config.CACHE_FILE
    if not os.path.exists(path):
        print(f"캐시 파일이 없습니다: {path}")
        return 0
    store = cache_module.Cache(path, config.CACHE_TTL, **({"clock": clock} if clock else {}))
    before = store.stats(days)
    if before is None:
        print(f"캐시 파일을 읽지 못했습니다: {path}", file=sys.stderr)
        return 1
    if args.dry_run:
        print(f"{days}일보다 오래된 스냅샷: {before['older']}개 (전체 {before['total']}개). 지우지 않았습니다.")
        return 0
    deleted = store.prune(days)
    after = store.stats()
    if after is None or deleted != before["older"]:
        print(f"정리하지 못했습니다(삭제 {deleted}개, 대상 {before['older']}개): {path}", file=sys.stderr)
        return 1
    print(f"{days}일보다 오래된 스냅샷 {deleted}개를 삭제했습니다. 남은 스냅샷 {after['total']}개.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
