"""Skill 域稳定错误分类；消息固定，details 仅接受结构化的安全元数据。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Literal, overload

_STRING_DETAILS = {
    "field": re.compile(r"[a-z][a-z0-9_.:-]{0,63}"),
    "reason": re.compile(r"[a-z][a-z0-9_]{0,63}"),
}
_INTEGER_DETAILS = frozenset({"limit", "actual", "expected"})
_MAX_DETAIL_INTEGER = (1 << 63) - 1
_FIXED_FIELDS = frozenset({"code", "status_code", "message", "retryable"})


def _freeze_details(details: Mapping[str, object] | None) -> Mapping[str, object]:
    frozen: dict[str, object] = {}
    if details is None:
        return MappingProxyType(frozen)
    if not isinstance(details, Mapping):
        raise TypeError("details must be a structured mapping")
    for key, value in details.items():
        pattern = _STRING_DETAILS.get(key)
        if pattern is not None:
            if not isinstance(value, str) or pattern.fullmatch(value) is None:
                raise ValueError("error detail value is invalid")
        elif key in _INTEGER_DETAILS:
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= _MAX_DETAIL_INTEGER
            ):
                raise ValueError("error detail count is invalid")
        else:
            raise ValueError("error detail key is invalid")
        frozen[key] = value
    return MappingProxyType(frozen)


def _restore_error(error_type: type[SkillError], details: dict[str, object]) -> SkillError:
    return error_type(details=details)


class SkillError(Exception):
    """固定分类、只读 details 与不可重绑定的异常实例。"""

    __slots__ = ("_details",)
    code = "skill_error"
    status_code = 500
    message = "skill error"
    retryable = False

    def __init__(self, *, details: Mapping[str, object] | None = None) -> None:
        super().__init__(self.message)
        object.__setattr__(self, "_details", _freeze_details(details))

    @overload
    def __getattribute__(self, name: Literal["code", "message"]) -> str: ...

    @overload
    def __getattribute__(self, name: Literal["status_code"]) -> int: ...

    @overload
    def __getattribute__(self, name: Literal["retryable"]) -> bool: ...

    @overload
    def __getattribute__(self, name: Literal["details"]) -> Mapping[str, object]: ...

    @overload
    def __getattribute__(self, name: str) -> Any: ...

    def __getattribute__(self, name: str) -> object:
        if name in _FIXED_FIELDS:
            return getattr(type(self), name)
        if name == "details":
            return object.__getattribute__(self, "_details")
        if name == "args":
            return (type(self).message,)
        return super().__getattribute__(name)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("skill error instances are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("skill error instances are immutable")

    def __str__(self) -> str:
        return type(self).message

    def __reduce__(self) -> tuple[object, tuple[object, ...]]:
        return (_restore_error, (type(self), dict(self.details)))

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"


class InvalidRequest(SkillError):
    code = "invalid_request"
    status_code = 422
    message = "skill request is invalid"


class ArtifactNotFound(SkillError):
    code = "artifact_not_found"
    status_code = 404
    message = "skill artifact is not found"


class UnauthorizedCaller(SkillError):
    code = "unauthorized_caller"
    status_code = 403
    message = "caller is not allowed to access this skill artifact"


class ImmutableArtifact(SkillError):
    code = "immutable_artifact"
    status_code = 409
    message = "skill artifact is immutable and cannot be modified"


class ContentDigestMismatch(SkillError):
    code = "content_digest_mismatch"
    status_code = 422
    message = "content digest does not match the stored artifact"
