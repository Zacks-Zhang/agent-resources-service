"""手工记忆域稳定错误分类；消息与 details 不得包含正文、令牌或 assertion。"""

from __future__ import annotations

from collections.abc import Mapping


class MemoryError(Exception):
    """记忆域失败基类：code 与 HTTP 语义稳定，供 API 层直接映射。"""

    code = "memory_error"
    status_code = 500
    message = "memory error"
    retryable = False

    def __init__(
        self, message: str | None = None, *, details: Mapping[str, object] | None = None
    ) -> None:
        super().__init__(message or self.message)
        self.details: dict[str, object] = dict(details) if details is not None else {}

    @property
    def detail(self) -> str:
        return str(self.args[0]) if self.args else self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"


class AuthenticationRequired(MemoryError):
    code = "authentication_required"
    status_code = 401
    message = "memory authentication is required"


class PermissionDenied(MemoryError):
    code = "permission_denied"
    status_code = 403
    message = "caller is not allowed to perform this memory operation"


class ScopeViolation(MemoryError):
    code = "scope_violation"
    status_code = 403
    message = "requested memory scope does not match the verified actor scope"


class CallerScopeMismatch(MemoryError):
    code = "caller_scope_mismatch"
    status_code = 404
    message = "caller scope does not match the requested resource"


class InvalidRequest(MemoryError):
    code = "invalid_request"
    status_code = 422
    message = "memory request is invalid"


class SpaceNotFound(MemoryError):
    code = "space_not_found"
    status_code = 404
    message = "memory space is not found"


class EpisodeNotFound(MemoryError):
    code = "episode_not_found"
    status_code = 404
    message = "episode is not found"


class ItemNotFound(MemoryError):
    code = "item_not_found"
    status_code = 404
    message = "memory item is not found"


class RevisionNotFound(MemoryError):
    code = "revision_not_found"
    status_code = 404
    message = "memory revision is not found"


class TaskNotFound(MemoryError):
    code = "task_not_found"
    status_code = 404
    message = "memory task is not found"


class IdempotencyKeyRequired(MemoryError):
    code = "idempotency_key_required"
    status_code = 400
    message = "Idempotency-Key header is required"


class IdempotencyConflict(MemoryError):
    code = "idempotency_key_conflict"
    status_code = 409
    message = "idempotency key was already used with a different request"


class SpaceAlreadyExists(MemoryError):
    code = "space_already_exists"
    status_code = 409
    message = "memory space already exists"


class RevisionConflict(MemoryError):
    code = "revision_conflict"
    status_code = 409
    message = "memory item revision does not match the current revision"


class SpaceNotActive(MemoryError):
    code = "space_not_active"
    status_code = 409
    message = "memory space is not active"


class ExportNotReady(MemoryError):
    code = "export_not_ready"
    status_code = 409
    message = "memory export is not ready"


class StaleLease(MemoryError):
    code = "stale_lease"
    status_code = 409
    message = "memory task lease is no longer owned by this worker"


class TaskAuthorizationDenied(MemoryError):
    code = "task_authorization_denied"
    status_code = 403
    message = "memory task authorization is denied"


class TaskAuthorizationUnavailable(MemoryError):
    code = "task_authorization_unavailable"
    status_code = 503
    retryable = True
    message = "memory task authorization is unavailable"


class SpaceUnavailable(MemoryError):
    code = "space_unavailable"
    status_code = 503
    retryable = True
    message = "memory space is temporarily unavailable"


class ActorVerificationUnavailable(MemoryError):
    code = "actor_verification_unavailable"
    status_code = 503
    message = "actor verification is unavailable"


class CallerScopeUnavailable(MemoryError):
    code = "caller_scope_unavailable"
    status_code = 503
    retryable = True
    message = "caller scope is unavailable"
