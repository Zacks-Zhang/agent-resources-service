"""Skill 域的调用方隔离维度和共享输入校验基元。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import cast

from ars.contracts.canonicalization import canonical_bytes

from .artifact_errors import ArtifactNotFound

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_JSON_DEPTH = 64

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
    "ensure_same_caller",
    "ensure_text",
    "thaw_json",
]


def ensure_identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or _IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"{name} is not a safe identifier")


def ensure_nonempty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty trimmed string")


def ensure_text(value: str, name: str, *, limit: int) -> None:
    ensure_positive(limit, "limit")
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"{name} must be non-empty text without NUL")
    if len(value) > limit:
        raise ValueError(f"{name} must not exceed {limit} characters")


def ensure_digest(value: str, name: str) -> None:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be a sha256 digest")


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


def _push_container(value: object, name: str, active: set[int]) -> int:
    marker = id(value)
    if marker in active:
        raise ValueError(f"{name} contains a JSON cycle")
    active.add(marker)
    return marker


def _normalize_mapping(
    value: Mapping[object, object], name: str, depth: int, active: set[int]
) -> dict[str, object]:
    marker = _push_container(value, name, active)
    normalized: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str) or "\x00" in key:
            raise ValueError(f"{name} must be a JSON object with string keys")
        normalized[key] = _normalize_json(item, name, depth + 1, active)
    active.remove(marker)
    return normalized


def _normalize_json(value: object, name: str, depth: int, active: set[int]) -> object:
    if depth > _MAX_JSON_DEPTH:
        raise ValueError(f"{name} exceeds the maximum JSON depth")
    if isinstance(value, Mapping):
        return _normalize_mapping(value, name, depth, active)
    if type(value) is list:
        marker = _push_container(value, name, active)
        normalized = [_normalize_json(item, name, depth + 1, active) for item in value]
        active.remove(marker)
        return normalized
    if type(value) is str:
        if "\x00" in value:
            raise ValueError(f"{name} must not contain NUL")
        return value
    if value is None or type(value) in {bool, int, float}:
        return value
    raise ValueError(f"{name} contains a non-JSON value")


def _freeze_json(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


def ensure_json_object(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a JSON object with string keys")
    normalized = _normalize_mapping(value, name, 0, set())
    canonical_bytes(normalized)
    return cast(Mapping[str, object], _freeze_json(normalized))


def thaw_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw_json(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class CallerScope:
    tenant_id: str
    caller_id: str

    def __post_init__(self) -> None:
        ensure_identifier(self.tenant_id, "tenant_id")
        ensure_identifier(self.caller_id, "caller_id")

    @property
    def key(self) -> tuple[str, str]:
        return (self.tenant_id, self.caller_id)


def ensure_same_caller(scope: CallerScope, resource_scope: CallerScope) -> None:
    """Hide cross-caller resources with the same error used for missing artifacts."""

    if scope.key != resource_scope.key:
        raise ArtifactNotFound()
