"""知识库域稳定错误分类；消息与 details 不得包含正文、令牌或 assertion。"""

from __future__ import annotations

from collections.abc import Mapping


class KnowledgeError(Exception):
    """知识库域失败基类：code 与 HTTP 语义稳定，供 API 层直接映射。"""

    code = "knowledge_error"
    status_code = 500
    message = "knowledge error"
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


class AuthenticationRequired(KnowledgeError):
    code = "authentication_required"
    status_code = 401
    message = "knowledge authentication is required"


class PermissionDenied(KnowledgeError):
    code = "permission_denied"
    status_code = 403
    message = "caller is not allowed to perform this knowledge operation"


class ScopeViolation(KnowledgeError):
    code = "scope_violation"
    status_code = 403
    message = "requested knowledge filter does not match the verified actor scope"


class CallerScopeMismatch(KnowledgeError):
    code = "caller_scope_mismatch"
    status_code = 404
    message = "caller scope does not match the requested resource"


class IdempotencyKeyRequired(KnowledgeError):
    code = "idempotency_key_required"
    status_code = 400
    message = "Idempotency-Key header is required"


class IdempotencyConflict(KnowledgeError):
    code = "idempotency_key_conflict"
    status_code = 409
    message = "idempotency key was already used with a different request"


class KnowledgeBaseNotFound(KnowledgeError):
    code = "knowledge_base_not_found"
    status_code = 404
    message = "knowledge base is not found"


class DocumentNotFound(KnowledgeError):
    code = "document_not_found"
    status_code = 404
    message = "document is not found"


class VersionNotFound(KnowledgeError):
    code = "document_version_not_found"
    status_code = 404
    message = "document version is not found"


class ChunkNotFound(KnowledgeError):
    code = "chunk_not_found"
    status_code = 404
    message = "chunk is not found"


class IndexRevisionNotFound(KnowledgeError):
    code = "index_revision_not_found"
    status_code = 404
    message = "index revision is not found"


class TaskNotFound(KnowledgeError):
    code = "task_not_found"
    status_code = 404
    message = "knowledge task is not found"


class UploadSessionNotFound(KnowledgeError):
    code = "upload_session_not_found"
    status_code = 404
    message = "upload session is not found"


class InvalidRequest(KnowledgeError):
    code = "invalid_request"
    status_code = 422
    message = "knowledge request is invalid"


class CapabilityUnsupported(KnowledgeError):
    code = "capability_unsupported"
    status_code = 422
    message = "requested capability is not supported by the knowledge provider"


class UploadMismatch(KnowledgeError):
    code = "upload_mismatch"
    status_code = 422
    message = "uploaded object does not match the declared upload"


class UploadTooLarge(KnowledgeError):
    code = "upload_too_large"
    status_code = 413
    message = "declared upload size exceeds the provider limit"


class KnowledgeBaseNotActive(KnowledgeError):
    code = "knowledge_base_not_active"
    status_code = 409
    message = "knowledge base is not active"


class DocumentNotActive(KnowledgeError):
    code = "document_not_active"
    status_code = 409
    message = "document is not active"


class IndexRevisionConflict(KnowledgeError):
    code = "index_revision_conflict"
    status_code = 409
    message = "index configuration is identical to the latest index revision"


class RevisionConflict(KnowledgeError):
    code = "revision_conflict"
    status_code = 409
    message = "knowledge base revision does not match the current revision"


class InvalidCursor(KnowledgeError):
    code = "invalid_cursor"
    status_code = 400
    message = "list cursor is malformed, expired or bound to another context"


class IndexNotReady(KnowledgeError):
    code = "index_not_ready"
    status_code = 409
    retryable = True
    message = "knowledge index revision is not published for retrieval"


class UploadSessionNotOpen(KnowledgeError):
    code = "upload_session_not_open"
    status_code = 409
    message = "upload session is not open"


class TaskNotRetryable(KnowledgeError):
    code = "task_not_retryable"
    status_code = 409
    message = "only a failed knowledge task can be retried"


class StaleLease(KnowledgeError):
    code = "stale_lease"
    status_code = 409
    message = "knowledge task lease is no longer owned by this worker"


class KnowledgeUnavailable(KnowledgeError):
    code = "knowledge_unavailable"
    status_code = 503
    retryable = True
    message = "knowledge service is temporarily unavailable"


class ObjectUnavailable(KnowledgeError):
    code = "object_unavailable"
    status_code = 503
    retryable = True
    message = "object storage is temporarily unavailable"


class ObjectTooLarge(KnowledgeError):
    code = "object_too_large"
    status_code = 422
    message = "object exceeds the bounded read"


class RetrievalTimeout(KnowledgeError):
    code = "retrieval_timeout"
    status_code = 504
    retryable = True
    message = "knowledge retrieval exceeded its bounded timeout"


class ActorVerificationUnavailable(KnowledgeError):
    code = "actor_verification_unavailable"
    status_code = 503
    message = "actor verification is unavailable"


class CallerScopeUnavailable(KnowledgeError):
    code = "caller_scope_unavailable"
    status_code = 503
    retryable = True
    message = "caller scope is unavailable"
