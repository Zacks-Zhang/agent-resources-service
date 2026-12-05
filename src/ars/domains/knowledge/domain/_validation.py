"""知识库域共享的运行时校验基元（自包含，不依赖其他域）。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime

from ars.contracts.canonicalization import canonical_bytes

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def ensure_identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"{name} is not a safe identifier")


def ensure_nonempty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty trimmed string")


def ensure_text(value: str, name: str, *, limit: int | None = None) -> None:
    """自由文本（标题、正文）：非空、无 NUL、可选长度上界，但不要求 trimmed。"""

    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty string")
    if limit is not None and len(value) > limit:
        raise ValueError(f"{name} must not exceed {limit} characters")


def ensure_digest(value: str, name: str) -> None:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be a sha256 digest")


def ensure_hex_digest(value: str, name: str) -> None:
    if not isinstance(value, str) or HEX_DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be a lowercase hexadecimal sha256 digest")


def ensure_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def ensure_optional_aware(value: datetime | None, name: str) -> None:
    if value is not None:
        ensure_aware(value, name)


def ensure_positive(value: int, name: str, *, allow_zero: bool = False) -> None:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        kind = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a {kind} integer")


def ensure_bounded(value: int, name: str, *, minimum: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")


def ensure_json_object(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a JSON object with string keys")
    result = dict(value)
    canonical_bytes(result)
    return result


def require_instance(value: object, expected: type, name: str) -> None:
    if not isinstance(value, expected):
        raise TypeError(f"{name} must be a {expected.__name__}")
