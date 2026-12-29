"""Typed environment configuration.

Each service declares a frozen dataclass; fields are populated from
environment variables named ``<PREFIX>_<FIELD>`` (uppercase). Supported
field types: str, int, float, bool, list[str] (comma-separated).

"""

from __future__ import annotations

import dataclasses
import os
from typing import Any, TypeVar

__all__ = ["load_config", "env_bool", "env_int", "env_str"]

T = TypeVar("T")

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _coerce(raw: str, target: type) -> Any:
    origin = getattr(target, "__origin__", None)
    if target is bool:
        low = raw.strip().lower()
        if low in _TRUE:
            return True
        if low in _FALSE:
            return False
        raise ValueError(f"invalid boolean env value: {raw!r}")
    if target is int:
        return int(raw)
    if target is float:
        return float(raw)
    if origin in (list, tuple):
        (inner,) = getattr(target, "__args__", (str,))
        items = [item.strip() for item in raw.split(",") if item.strip()]
        if inner is int:
            return [int(i) for i in items]
        return items
    return raw


def load_config(cls: type[T], prefix: str = "EAIP_") -> T:
    """Build ``cls`` from environment variables, falling back to defaults."""
    values: dict[str, Any] = {}
    for field in dataclasses.fields(cls):
        env_name = f"{prefix}{field.name}".upper()
        raw = os.environ.get(env_name)
        if raw is None or raw == "":
            continue  # dataclass default (or default_factory) applies
        try:
            values[field.name] = _coerce(raw, field.type)
        except ValueError as exc:
            raise ValueError(f"env var {env_name}: {exc}") from exc
    return cls(**values)


def env_str(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_int(name: str, default: int = 0) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw else default


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if not raw:
        return default
    return raw.strip().lower() in _TRUE
