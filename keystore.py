"""화면에서 넣은 API 키 보관: keys.json(본인만 읽는 권한 600) ↔ config.API_KEYS.

키 값은 이 파일과 메모리에만 있다. 어떤 응답·로그·예외 메시지에도 넣지 않는다.
.env 에 적어 둔 키는 그대로 쓰이고, 화면에서 넣은 키가 있으면 그것이 우선한다.
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Optional

import config

_lock = threading.Lock()
# 서비스 이름 → 화면에서 넣기 전(.env)의 값. 화면에서 넣은 키를 지우면 이 값으로 돌아간다.
_env_values: dict = {}
_KEY_PATTERN = re.compile(r"[A-Za-z0-9_.\-]+")


class KeyError_(ValueError):
    """사용자에게 그대로 보여 줘도 되는 사유. 키 값은 들어가지 않는다."""


def _read(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        name: value.strip()
        for name, value in data.items()
        if name in config.EDITABLE_KEYS and isinstance(value, str) and valid(value.strip())
    }


def _write(path: str, keys: dict) -> None:
    """임시 파일에 쓰고 바꿔치기한다. 처음부터 600 으로 만든다."""
    if not keys:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        return
    temp = path + ".tmp"
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(keys, handle)
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, path)


def valid(value: str) -> bool:
    return (
        config.KEY_MIN_LENGTH <= len(value) <= config.KEY_MAX_LENGTH
        and _KEY_PATTERN.fullmatch(value) is not None
    )


def load(path: str) -> None:
    """앱을 켤 때 한 번: 파일에 저장해 둔 키를 config.API_KEYS 에 얹는다."""
    with _lock:
        _env_values.clear()
        for name, value in _read(path).items():
            _env_values[name] = config.API_KEYS.get(name, "")
            config.API_KEYS[name] = value


def stored(path: str) -> list:
    """화면에서 넣어 파일에 저장된 서비스 이름 (값은 내놓지 않는다)."""
    with _lock:
        return sorted(_read(path))


def save(path: str, name: object, value: object) -> None:
    """키 하나를 저장한다. 형식이 맞지 않으면 KeyError_."""
    if name not in config.EDITABLE_KEYS:
        raise KeyError_("화면에서 키를 넣을 수 없는 서비스")
    if not isinstance(value, str) or not valid(value.strip()):
        raise KeyError_(
            f"키 형식이 올바르지 않음 — 영문·숫자로 된 {config.KEY_MIN_LENGTH}–{config.KEY_MAX_LENGTH}자여야 합니다"
        )
    value = value.strip()
    with _lock:
        keys = _read(path)
        keys[name] = value
        try:
            _write(path, keys)
        except OSError:
            raise KeyError_("키 파일을 쓸 수 없음 (폴더 권한을 확인하세요)") from None
        _env_values.setdefault(name, config.API_KEYS.get(name, ""))
        config.API_KEYS[name] = value


def remove(path: str, name: object) -> Optional[bool]:
    """화면에서 넣은 키를 지운다. 지웠으면 True, 파일에 없던 키면 False."""
    if name not in config.EDITABLE_KEYS:
        raise KeyError_("화면에서 키를 넣을 수 없는 서비스")
    with _lock:
        keys = _read(path)
        if name not in keys:
            return False
        del keys[name]
        try:
            _write(path, keys)
        except OSError:
            raise KeyError_("키 파일을 쓸 수 없음 (폴더 권한을 확인하세요)") from None
        config.API_KEYS[name] = _env_values.pop(name, "")
        return True
