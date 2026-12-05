"""数据库行到领域模型的映射与插入参数；行值类型或形状不符视为数据损坏并显式失败。"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from ars.domains.model.domain.models import (
    FinishReason,
    IdempotencyState,
    InvocationStatus,
    Model,
    ModelAlias,
    ModelCapabilities,
    ModelEndpoint,
    ModelInvocation,
    RouteCandidate,
    RoutePolicy,
    RouteRevision,
    StoredResponse,
    Usage,
)
from ars.domains.model.domain.scope import CallerScope

from ._session import (
    bool_value,
    bytes_value,
    datetime_value,
    int_value,
    json_object_value,
    json_value,
    optional_datetime,
    optional_int,
    optional_text,
    scope_parameters,
    text_value,
    uuid_value,
)

_CAPABILITY_NAMES = frozenset(
    {"chat", "tools", "vision", "embedding", "rerank", "json_schema", "stream"}
)


def _object(value: object, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"{name} must be a JSON object")
    return value


def capabilities_from_json(value: object) -> ModelCapabilities:
    raw = _object(value, "capabilities")
    if set(raw) != _CAPABILITY_NAMES:
        raise TypeError("capabilities must carry exactly the seven capability names")
    return ModelCapabilities(**{name: bool_value(raw, name) for name in _CAPABILITY_NAMES})


def candidates_from_json(value: object) -> tuple[RouteCandidate, ...]:
    if not isinstance(value, list):
        raise TypeError("candidates must be a JSON array")
    return tuple(
        RouteCandidate(
            endpoint_id=text_value(_object(item, "candidate"), "endpoint_id"),
            weight=int_value(_object(item, "candidate"), "weight"),
        )
        for item in value
    )


def policy_from_json(value: object) -> RoutePolicy:
    raw = _object(value, "policy")
    return RoutePolicy(
        allow_failover=bool_value(raw, "allow_failover"),
        data_region=text_value(raw, "data_region"),
    )


def model_from_row(row: Mapping[str, Any]) -> Model:
    return Model(
        model_id=text_value(row, "model_id"),
        display_name=text_value(row, "display_name"),
        capabilities=capabilities_from_json(json_value(row, "capabilities")),
        max_context_tokens=int_value(row, "max_context_tokens"),
        max_output_tokens=int_value(row, "max_output_tokens"),
    )


def endpoint_from_row(row: Mapping[str, Any]) -> ModelEndpoint:
    return ModelEndpoint(
        endpoint_id=text_value(row, "endpoint_id"),
        model_id=text_value(row, "model_id"),
        provider_id=text_value(row, "provider_id"),
        provider_model_id=text_value(row, "provider_model_id"),
        base_url=text_value(row, "base_url"),
        secret_ref=text_value(row, "secret_ref"),
        data_region=text_value(row, "data_region"),
    )


def alias_from_row(row: Mapping[str, Any]) -> ModelAlias:
    return ModelAlias(
        alias=text_value(row, "alias"),
        model_id=text_value(row, "model_id"),
        current_revision=int_value(row, "current_revision"),
    )


def route_revision_from_row(row: Mapping[str, Any]) -> RouteRevision:
    return RouteRevision(
        alias=text_value(row, "alias"),
        revision=int_value(row, "revision"),
        model_id=text_value(row, "model_id"),
        candidates=candidates_from_json(json_value(row, "candidates")),
        policy=policy_from_json(json_value(row, "policy")),
        published_at=datetime_value(row, "published_at"),
    )


def invocation_from_row(row: Mapping[str, Any]) -> ModelInvocation:
    finish_reason = optional_text(row, "finish_reason")
    return ModelInvocation(
        invocation_id=uuid_value(row, "invocation_id"),
        operation=text_value(row, "operation"),
        request_hash=text_value(row, "request_hash"),
        alias=text_value(row, "alias"),
        status=InvocationStatus(text_value(row, "status")),
        usage=Usage(
            prompt_tokens=optional_int(row, "prompt_tokens"),
            completion_tokens=optional_int(row, "completion_tokens"),
            total_tokens=optional_int(row, "total_tokens"),
        ),
        created_at=datetime_value(row, "created_at"),
        route_revision=optional_int(row, "route_revision"),
        endpoint_id=optional_text(row, "endpoint_id"),
        provider_model_id=optional_text(row, "provider_model_id"),
        provider_request_id=optional_text(row, "provider_request_id"),
        finish_reason=None if finish_reason is None else FinishReason(finish_reason),
        latency_ms=optional_int(row, "latency_ms"),
        error_code=optional_text(row, "error_code"),
        completed_at=optional_datetime(row, "completed_at"),
    )


def stored_response_from_row(row: Mapping[str, Any]) -> StoredResponse:
    headers = (
        json_object_value(row, "response_headers") if row["response_headers"] is not None else {}
    )
    if any(not isinstance(value, str) for value in headers.values()):
        raise TypeError("response_headers must map header names to strings")
    return StoredResponse(
        operation=text_value(row, "operation"),
        idempotency_key=text_value(row, "idempotency_key"),
        request_hash=text_value(row, "request_hash"),
        principal_digest=text_value(row, "principal_digest"),
        state=IdempotencyState(text_value(row, "state")),
        http_status=optional_int(row, "http_status"),
        response_headers=headers,
        response_body=bytes_value(row, "response_body")
        if row["response_body"] is not None
        else b"",
        response_digest=optional_text(row, "response_digest"),
        expires_at=datetime_value(row, "expires_at"),
    )


def model_parameters(scope: CallerScope, model: Model) -> dict[str, object]:
    return scope_parameters(scope) | {
        "model_id": model.model_id,
        "display_name": model.display_name,
        "capabilities": json.dumps(
            {name: getattr(model.capabilities, name) for name in sorted(_CAPABILITY_NAMES)}
        ),
        "max_context_tokens": model.max_context_tokens,
        "max_output_tokens": model.max_output_tokens,
    }


def endpoint_parameters(scope: CallerScope, endpoint: ModelEndpoint) -> dict[str, object]:
    return scope_parameters(scope) | {
        "endpoint_id": endpoint.endpoint_id,
        "model_id": endpoint.model_id,
        "provider_id": endpoint.provider_id,
        "provider_model_id": endpoint.provider_model_id,
        "base_url": endpoint.base_url,
        "secret_ref": endpoint.secret_ref,
        "data_region": endpoint.data_region,
    }


def route_revision_parameters(scope: CallerScope, revision: RouteRevision) -> dict[str, object]:
    return scope_parameters(scope) | {
        "alias": revision.alias,
        "revision": revision.revision,
        "model_id": revision.model_id,
        "candidates": json.dumps(
            [
                {"endpoint_id": item.endpoint_id, "weight": item.weight}
                for item in revision.candidates
            ]
        ),
        "policy": json.dumps(
            {
                "allow_failover": revision.policy.allow_failover,
                "data_region": revision.policy.data_region,
            }
        ),
        "published_at": revision.published_at,
    }


def invocation_parameters(invocation: ModelInvocation) -> dict[str, object]:
    return {
        "invocation_id": invocation.invocation_id,
        "operation": invocation.operation,
        "request_hash": invocation.request_hash,
        "alias": invocation.alias,
        "status": invocation.status.value,
        "route_revision": invocation.route_revision,
        "endpoint_id": invocation.endpoint_id,
        "provider_model_id": invocation.provider_model_id,
        "provider_request_id": invocation.provider_request_id,
        "prompt_tokens": invocation.usage.prompt_tokens,
        "completion_tokens": invocation.usage.completion_tokens,
        "total_tokens": invocation.usage.total_tokens,
        "finish_reason": None
        if invocation.finish_reason is None
        else invocation.finish_reason.value,
        "latency_ms": invocation.latency_ms,
        "error_code": invocation.error_code,
        "created_at": invocation.created_at,
        "completed_at": invocation.completed_at,
    }
