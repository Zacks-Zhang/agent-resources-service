"""Skill 域的 caller 作用域与共享校验基元（自包含，不依赖其他域）。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, cast

from ars.contracts.canonicalization import canonical_bytes

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

__all__ = [
    "CallerScope",
    "ensure_aware",
    "ensure_bounded",
    "ensure_digest",
    "ensure_identifier",
    "ensure_json_object",
    "ensure_nonempty",
    "ensure_optional_aware",
    "ensure_positive",
    "ensure_text",
    "require_instance",
    "thaw_json",
]


def ensure_identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"{name} is not a safe identifier")


def ensure_nonempty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty trimmed string")


def ensure_text(value: str, name: str, *, limit: int | None = None) -> None:
    """自由文本：非空、无 NUL、可选长度上界，但不要求 trimmed。"""

    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty string")
    if limit is not None and len(value) > limit:
        raise ValueError(f"{name} must not exceed {limit} characters")


def ensure_digest(value: str, name: str) -> None:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} is not a sha256 digest")


def ensure_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def ensure_optional_aware(value: datetime | None, name: str) -> None:
    """可选时间戳：非 None 时必须带时区。"""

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


def _freeze_json(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze_json(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item) for item in value)
    return value


def thaw_json(value: object) -> object:
    """把只读 JSON 树还原成可直接规范化的 dict/list 副本。"""

    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw_json(item) for item in value]
    return value


def ensure_json_object(value: object, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a JSON object with string keys")
    plain = thaw_json(value)
    object_value = cast(dict[str, Any], plain)
    canonical_bytes(object_value)
    return cast(Mapping[str, Any], _freeze_json(object_value))


def require_instance(value: object, expected: type, name: str) -> None:
    if not isinstance(value, expected):
        raise TypeError(f"{name} must be a {expected.__name__}")


@dataclass(frozen=True, slots=True)
class CallerScope:
    """Skill 域的 caller 隔离维度；跨 caller 资源与不存在的资源不可区分。"""

    tenant_id: str
    caller_id: str

    def __post_init__(self) -> None:
        ensure_identifier(self.tenant_id, "tenant_id")
        ensure_identifier(self.caller_id, "caller_id")

    @property
    def key(self) -> tuple[str, str]:
        return (self.tenant_id, self.caller_id)
