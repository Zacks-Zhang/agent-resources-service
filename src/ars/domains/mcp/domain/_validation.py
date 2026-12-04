"""MCP 控制面共享的运行时校验基元。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime

from ars.contracts.canonicalization import canonical_bytes

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def ensure_identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"{name} is not a safe identifier")


def ensure_nonempty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty trimmed string")


def ensure_digest(value: str, name: str) -> None:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be a sha256 digest")


def ensure_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def ensure_positive(value: int, name: str, *, allow_zero: bool = False) -> None:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        kind = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a {kind} integer")


def ensure_json_object(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a JSON object with string keys")
    result = dict(value)
    canonical_bytes(result)
    return result


def ensure_mapping_ints(value: object, name: str) -> dict[str, int]:
    raw = ensure_json_object(value, name)
    result: dict[str, int] = {}
    for key, item in raw.items():
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ValueError(f"{name} must map identifiers to non-negative integers")
        result[key] = item
    return result
