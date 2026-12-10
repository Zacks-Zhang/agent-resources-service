"""ModelInvocation 记录构造：prepared→成功/失败终态与不含正文的事件 payload。

成功记录实际路由、provider 标识、用量、finish reason 与时延；失败记录实际路由与稳定错误码，
其中 outcome_unknown 与其他失败状态区分。事件只含标识、状态、计数与用量是否已知。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol
from uuid import uuid4

from ars.domains.model.domain.errors import InvalidUpstreamResponse, ModelError, OutcomeUnknown
from ars.domains.model.domain.events import invocation_aggregate, model_event
from ars.domains.model.domain.models import (
    FinishReason,
    InvocationStatus,
    ModelEndpoint,
    ModelInvocation,
    Usage,
)
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.providers.spi import ChatResult
from ars.kernel.events.models import EventDraft

from .route import ResolvedRoute


class ProviderResult(Protocol):
    """provider 结果的公共计量与标识字段；正文不进入记录。"""

    @property
    def usage(self) -> Usage: ...

    @property
    def provider_request_id(self) -> str | None: ...

    @property
    def provider_model(self) -> str: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class Attempt:
    route: ResolvedRoute
    endpoint: ModelEndpoint
    latency_ms: int
    completed_at: datetime


@dataclass(frozen=True, slots=True)
class Timing:
    latency_ms: int
    completed_at: datetime


def prepare(
    *, operation: str, request_hash: str, alias: str, created_at: datetime
) -> ModelInvocation:
    return ModelInvocation(
        invocation_id=uuid4(),
        operation=operation,
        request_hash=request_hash,
        alias=alias,
        status=InvocationStatus.PREPARED,
        usage=Usage.unknown(),
        created_at=created_at,
        route_revision=None,
        endpoint_id=None,
        provider_model_id=None,
        provider_request_id=None,
        finish_reason=None,
        latency_ms=None,
        error_code=None,
        completed_at=None,
    )


def succeed_chat(
    prepared: ModelInvocation, result: ChatResult, attempt: Attempt
) -> ModelInvocation:
    try:
        finish_reason: FinishReason | None = FinishReason(result.finish_reason)
    except ValueError:
        raise InvalidUpstreamResponse() from None
    return _succeeded(prepared, result, attempt, finish_reason)


def succeed_plain(
    prepared: ModelInvocation, result: ProviderResult, attempt: Attempt
) -> ModelInvocation:
    return _succeeded(prepared, result, attempt, None)


def _succeeded(
    prepared: ModelInvocation,
    result: ProviderResult,
    attempt: Attempt,
    finish_reason: FinishReason | None,
) -> ModelInvocation:
    return replace(
        prepared,
        status=InvocationStatus.SUCCEEDED,
        route_revision=attempt.route.snapshot.revision.revision,
        endpoint_id=attempt.endpoint.endpoint_id,
        provider_model_id=result.provider_model,
        provider_request_id=result.provider_request_id,
        finish_reason=finish_reason,
        usage=result.usage,
        latency_ms=attempt.latency_ms,
        completed_at=attempt.completed_at,
    )


def failure(
    prepared: ModelInvocation,
    error: ModelError,
    timing: Timing,
    *,
    route: ResolvedRoute | None,
    endpoint: ModelEndpoint | None,
) -> ModelInvocation:
    status = (
        InvocationStatus.OUTCOME_UNKNOWN
        if isinstance(error, OutcomeUnknown)
        else InvocationStatus.FAILED
    )
    return replace(
        prepared,
        status=status,
        route_revision=None if route is None else route.snapshot.revision.revision,
        endpoint_id=None if endpoint is None else endpoint.endpoint_id,
        provider_model_id=None if endpoint is None else endpoint.provider_model_id,
        latency_ms=timing.latency_ms,
        error_code=error.code,
        completed_at=timing.completed_at,
    )


def invocation_event(
    scope: CallerScope,
    invocation: ModelInvocation,
    event_type: str,
    extra: Mapping[str, object],
) -> EventDraft:
    payload: dict[str, object] = {
        "invocation_id": str(invocation.invocation_id),
        "operation": invocation.operation,
        "alias": invocation.alias,
        **extra,
    }
    return model_event(
        scope,
        invocation_aggregate(str(invocation.invocation_id)),
        event_type,
        payload,
        occurred_at=invocation.completed_at or invocation.created_at,
    )
