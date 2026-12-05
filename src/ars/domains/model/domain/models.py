"""模型域不可变模型：注册表、路由版本、幂等记录、调用记录与用量。

正文、密钥与内部端点不进入调用记录；`Usage` 只有“全部已知”与“全部未知”两种形态，
未知用量绝不以 0 伪装。
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, fields
from datetime import datetime
from enum import StrEnum
from typing import cast
from urllib.parse import urlsplit
from uuid import UUID

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")
SECRET_REF = re.compile(r"env:[A-Za-z_][A-Za-z0-9_]*")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
PROBLEM_STATUS = range(100, 600)


class InvocationStatus(StrEnum):
    PREPARED = "prepared"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    OUTCOME_UNKNOWN = "outcome_unknown"


class FinishReason(StrEnum):
    STOP = "stop"
    LENGTH = "length"
    CONTENT_FILTER = "content_filter"


class IdempotencyState(StrEnum):
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"


_TERMINAL_STATES = frozenset(
    {InvocationStatus.SUCCEEDED, InvocationStatus.FAILED, InvocationStatus.OUTCOME_UNKNOWN}
)
_ERROR_STATES = frozenset({InvocationStatus.FAILED, InvocationStatus.OUTCOME_UNKNOWN})


def body_digest(body: bytes) -> str:
    return "sha256:" + hashlib.sha256(body).hexdigest()


@dataclass(frozen=True, slots=True, kw_only=True)
class Usage:
    prompt_tokens: int | None
    completion_tokens: int | None
    total_tokens: int | None

    def __post_init__(self) -> None:
        values = (self.prompt_tokens, self.completion_tokens, self.total_tokens)
        if all(value is None for value in values):
            return
        if any(value is None for value in values):
            raise ValueError("usage must be entirely known or entirely unknown")
        for value in values:
            _nonnegative(cast(int, value), "usage")

    @classmethod
    def unknown(cls) -> Usage:
        return cls(prompt_tokens=None, completion_tokens=None, total_tokens=None)

    @property
    def known(self) -> bool:
        return self.total_tokens is not None


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelCapabilities:
    chat: bool
    tools: bool
    vision: bool
    embedding: bool
    rerank: bool
    json_schema: bool
    stream: bool

    def __post_init__(self) -> None:
        for field in fields(self):
            _boolean(getattr(self, field.name), field.name)


@dataclass(frozen=True, slots=True, kw_only=True)
class Model:
    model_id: str
    display_name: str
    capabilities: ModelCapabilities
    max_context_tokens: int
    max_output_tokens: int

    def __post_init__(self) -> None:
        _identifier(self.model_id, "model_id")
        _text(self.display_name, "display_name", limit=255)
        _instance(self.capabilities, ModelCapabilities, "capabilities")
        _positive(self.max_context_tokens, "max_context_tokens")
        _positive(self.max_output_tokens, "max_output_tokens")


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelEndpoint:
    endpoint_id: str
    model_id: str
    provider_id: str
    provider_model_id: str
    base_url: str
    secret_ref: str
    data_region: str

    def __post_init__(self) -> None:
        _identifier(self.endpoint_id, "endpoint_id")
        _identifier(self.model_id, "model_id")
        _identifier(self.provider_id, "provider_id")
        _text(self.provider_model_id, "provider_model_id", limit=255)
        _https_url(self.base_url)
        if not isinstance(self.secret_ref, str) or SECRET_REF.fullmatch(self.secret_ref) is None:
            raise ValueError("secret_ref must reference an environment variable as env:NAME")
        _identifier(self.data_region, "data_region")

    @property
    def provider_account(self) -> str:
        """限流维度：密钥引用的 sha256 前 16 位，不记录引用原文。"""

        return hashlib.sha256(self.secret_ref.encode()).hexdigest()[:16]


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelAlias:
    alias: str
    model_id: str
    current_revision: int

    def __post_init__(self) -> None:
        _identifier(self.alias, "alias")
        _identifier(self.model_id, "model_id")
        _nonnegative(self.current_revision, "current_revision")


@dataclass(frozen=True, slots=True, kw_only=True)
class RouteCandidate:
    endpoint_id: str
    weight: int

    def __post_init__(self) -> None:
        _identifier(self.endpoint_id, "endpoint_id")
        _positive(self.weight, "weight")


@dataclass(frozen=True, slots=True, kw_only=True)
class RoutePolicy:
    allow_failover: bool
    data_region: str

    def __post_init__(self) -> None:
        _boolean(self.allow_failover, "allow_failover")
        _identifier(self.data_region, "data_region")


@dataclass(frozen=True, slots=True, kw_only=True)
class RouteRevision:
    alias: str
    revision: int
    model_id: str
    candidates: tuple[RouteCandidate, ...]
    policy: RoutePolicy
    published_at: datetime

    def __post_init__(self) -> None:
        _identifier(self.alias, "alias")
        _positive(self.revision, "revision")
        _identifier(self.model_id, "model_id")
        candidates = tuple(self.candidates)
        if not candidates:
            raise ValueError("candidates must not be empty")
        for candidate in candidates:
            _instance(candidate, RouteCandidate, "candidate")
        object.__setattr__(self, "candidates", candidates)
        _instance(self.policy, RoutePolicy, "policy")
        _aware(self.published_at, "published_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelInvocation:
    invocation_id: UUID
    operation: str
    request_hash: str
    alias: str
    status: InvocationStatus
    usage: Usage
    created_at: datetime
    route_revision: int | None
    endpoint_id: str | None
    provider_model_id: str | None
    provider_request_id: str | None
    finish_reason: FinishReason | None
    latency_ms: int | None
    error_code: str | None
    completed_at: datetime | None

    def __post_init__(self) -> None:
        _instance(self.invocation_id, UUID, "invocation_id")
        _identifier(self.operation, "operation")
        _digest(self.request_hash, "request_hash")
        _identifier(self.alias, "alias")
        _instance(self.status, InvocationStatus, "status")
        _instance(self.usage, Usage, "usage")
        _aware(self.created_at, "created_at")
        if self.route_revision is not None:
            _positive(self.route_revision, "route_revision")
        for name in ("endpoint_id", "provider_model_id", "provider_request_id"):
            value = getattr(self, name)
            if value is not None:
                _text(value, name, limit=255)
        if self.finish_reason is not None:
            _instance(self.finish_reason, FinishReason, "finish_reason")
        if self.latency_ms is not None:
            _nonnegative(self.latency_ms, "latency_ms")
        _ensure_terminal_fields(self)


@dataclass(frozen=True, slots=True, kw_only=True)
class StoredResponse:
    """幂等记录：进行中只有身份字段，完成态保存原状态码、白名单头与原响应字节。"""

    operation: str
    idempotency_key: str
    request_hash: str
    principal_digest: str
    state: IdempotencyState
    http_status: int | None
    response_headers: Mapping[str, str]
    response_body: bytes
    response_digest: str | None
    expires_at: datetime | None

    def __post_init__(self) -> None:
        _identifier(self.operation, "operation")
        if not isinstance(self.idempotency_key, str) or not IDEMPOTENCY_KEY.fullmatch(
            self.idempotency_key
        ):
            raise ValueError("idempotency_key must match [A-Za-z0-9._:-]{1,255}")
        _digest(self.request_hash, "request_hash")
        _digest(self.principal_digest, "principal_digest")
        _instance(self.state, IdempotencyState, "state")
        headers = dict(self.response_headers)
        if any(
            not isinstance(key, str) or HEADER_NAME.fullmatch(key) is None or key != key.lower()
            for key in headers
        ) or any(not isinstance(value, str) for value in headers.values()):
            raise ValueError("response_headers must map lowercase header names to strings")
        object.__setattr__(self, "response_headers", headers)
        if not isinstance(self.response_body, bytes):
            raise TypeError("response_body must be bytes")
        if self.state is IdempotencyState.IN_PROGRESS:
            _ensure_in_progress(self)
        else:
            _ensure_completed(self)


def _ensure_in_progress(record: StoredResponse) -> None:
    if (
        record.http_status is not None
        or record.response_digest is not None
        or record.response_headers
        or record.response_body
    ):
        raise ValueError("an in-progress idempotency record must not carry a response")
    _ensure_expiry(record)


def _ensure_completed(record: StoredResponse) -> None:
    if record.http_status is None or record.http_status not in PROBLEM_STATUS:
        raise ValueError("a completed idempotency record must carry an HTTP status")
    if record.response_digest != body_digest(record.response_body):
        raise ValueError("response_digest does not match response_body")
    _ensure_expiry(record)


def _ensure_expiry(record: StoredResponse) -> None:
    if record.expires_at is None:
        raise ValueError("an idempotency record must carry expires_at")
    _aware(record.expires_at, "expires_at")


def _ensure_terminal_fields(invocation: ModelInvocation) -> None:
    if invocation.status not in _TERMINAL_STATES:
        if invocation.completed_at is not None or invocation.error_code is not None:
            raise ValueError("a prepared invocation must not be completed or carry an error")
        return
    if invocation.completed_at is None or invocation.latency_ms is None:
        raise ValueError("a terminal invocation must carry completed_at and latency_ms")
    _aware(invocation.completed_at, "completed_at")
    has_error = invocation.error_code is not None
    if has_error != (invocation.status in _ERROR_STATES):
        raise ValueError("error_code must be set exactly for failed or outcome-unknown invocations")
    if invocation.error_code is not None:
        _identifier(invocation.error_code, "error_code")


def _identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"{name} is not a safe identifier")


def _text(value: str, name: str, *, limit: int) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or "\x00" in value
        or len(value) > limit
    ):
        raise ValueError(f"{name} must be a non-empty trimmed string of at most {limit} characters")


def _digest(value: str, name: str) -> None:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be a sha256 digest")


def _positive(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def _nonnegative(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


def _boolean(value: bool, name: str) -> None:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a boolean")


def _aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def _instance(value: object, expected: type, name: str) -> None:
    if not isinstance(value, expected):
        raise TypeError(f"{name} must be a {expected.__name__}")


def _https_url(value: str) -> None:
    """只允许 https、host 非空且无 userinfo/query/fragment；路径（如 /v1）允许。"""

    if not isinstance(value, str) or _is_unsafe_url(value):
        raise ValueError("base_url must be an https URL without credentials, query or fragment")


def _is_unsafe_url(value: str) -> bool:
    parsed = urlsplit(value)
    return (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or bool(parsed.query)
        or bool(parsed.fragment)
    )
