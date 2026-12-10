"""模型域稳定错误分类；detail 与 details 必须脱敏，不得携带上游地址、密钥或上游原文。"""

from __future__ import annotations

import re
from collections.abc import Mapping

from ars.contracts.canonicalization import canonical_bytes

FORBIDDEN_DETAIL_KEYS = frozenset(
    {
        "authorization",
        "base_url",
        "content",
        "documents",
        "embedding",
        "input",
        "messages",
        "query",
        "secret",
        "token",
    }
)
_URL_LIKE = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)


class ModelError(Exception):
    """模型域失败基类：code 与 HTTP 语义稳定，供两个协议适配器直接映射。"""

    code = "model_error"
    status_code = 500
    message = "model error"
    retryable = False

    def __init__(
        self,
        message: str | None = None,
        *,
        details: Mapping[str, object] | None = None,
        retry_after_ms: int | None = None,
    ) -> None:
        detail = self.message if message is None else message
        if not isinstance(detail, str) or _URL_LIKE.search(detail) is not None:
            raise ValueError("model error detail must be sanitized text without addresses")
        if retry_after_ms is not None and (
            isinstance(retry_after_ms, bool)
            or not isinstance(retry_after_ms, int)
            or retry_after_ms < 1
        ):
            raise ValueError("retry_after_ms must be a positive integer")
        sanitized = {} if details is None else dict(details)
        _ensure_sanitized(sanitized)
        super().__init__(detail)
        self.details: dict[str, object] = sanitized
        self.retry_after_ms = retry_after_ms

    @property
    def detail(self) -> str:
        return str(self.args[0])

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"


class InvalidRequest(ModelError):
    code = "invalid_request"
    status_code = 400
    message = "model request is invalid"


class AuthenticationRequired(ModelError):
    code = "authentication_required"
    status_code = 401
    message = "model authentication is required"


class CallerScopeMismatch(ModelError):
    code = "caller_scope_mismatch"
    status_code = 403
    message = "caller scope does not match the requested resource"


class PermissionDenied(ModelError):
    code = "permission_denied"
    status_code = 403
    message = "caller is not allowed to perform this model operation"


class CallerScopeUnavailable(ModelError):
    code = "caller_scope_unavailable"
    status_code = 503
    retryable = True
    message = "caller scope is unavailable"


class IdempotencyKeyRequired(ModelError):
    code = "idempotency_key_required"
    status_code = 400
    message = "Idempotency-Key header is required"


class IdempotencyConflict(ModelError):
    code = "idempotency_key_conflict"
    status_code = 409
    message = "idempotency key was already used with a different request"


class IdempotencyInProgress(ModelError):
    code = "idempotency_in_progress"
    status_code = 409
    message = "the request for this idempotency key is still in progress"


class ExecutionModeUnsupported(ModelError):
    code = "execution_mode_unsupported"
    status_code = 422
    message = "execution mode is not supported by this model operation"


class AliasNotFound(ModelError):
    code = "alias_not_found"
    status_code = 404
    message = "model alias is not found"


class ModelAlreadyExists(ModelError):
    code = "model_already_exists"
    status_code = 409
    message = "model already exists"


class EndpointAlreadyExists(ModelError):
    code = "endpoint_already_exists"
    status_code = 409
    message = "model endpoint already exists"


class CapabilityUnsupported(ModelError):
    code = "capability_unsupported"
    status_code = 422
    message = "the routed model does not support the requested capability"


class UnsupportedDimensions(ModelError):
    code = "unsupported_dimensions"
    status_code = 400
    message = "the routed model does not support the requested dimensions"


class RouteUnavailable(ModelError):
    code = "route_unavailable"
    status_code = 503
    retryable = True
    message = "no routed endpoint can serve the request"


class CircuitOpen(ModelError):
    code = "circuit_open"
    status_code = 503
    retryable = True
    message = "the endpoint circuit is open"

    def __init__(self, *, retry_after_ms: int, message: str | None = None) -> None:
        super().__init__(message, retry_after_ms=retry_after_ms)


class RateLimited(ModelError):
    code = "rate_limit_exceeded"
    status_code = 429
    retryable = True
    message = "model invocation quota exceeded"

    def __init__(self, *, retry_after_ms: int, message: str | None = None) -> None:
        super().__init__(message, retry_after_ms=retry_after_ms)


class UpstreamFailed(ModelError):
    code = "upstream_failed"
    status_code = 502
    message = "the upstream model request failed"


class InvalidUpstreamResponse(ModelError):
    code = "invalid_upstream_response"
    status_code = 502
    message = "the upstream model response is invalid"


class UsageUnavailable(ModelError):
    code = "usage_unavailable"
    status_code = 502
    message = "the upstream model response did not report usage"


class OutcomeUnknown(ModelError):
    code = "outcome_unknown"
    status_code = 503
    message = "the upstream model outcome is unknown"


class InvalidConfig(ModelError):
    code = "invalid_config"
    status_code = 503
    message = "the model endpoint is not configured for this request"


class ModelUnavailable(ModelError):
    code = "model_unavailable"
    status_code = 503
    retryable = True
    message = "model service is temporarily unavailable"


class InvocationStateError(ModelError):
    """CAS 终态更新命中 0 行：prepared 记录已被并发完成或不再可见。"""

    code = "invocation_state_conflict"
    status_code = 503
    retryable = True
    message = "the invocation is no longer in the prepared state"


def _ensure_sanitized(value: object) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or key.lower() in FORBIDDEN_DETAIL_KEYS:
                raise ValueError("model error details must not carry forbidden keys")
            _ensure_sanitized(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _ensure_sanitized(item)
    elif isinstance(value, str):
        canonical_bytes(value)
        if _URL_LIKE.search(value) is not None:
            raise ValueError("model error details must not carry addresses")
    else:
        canonical_bytes(value)
