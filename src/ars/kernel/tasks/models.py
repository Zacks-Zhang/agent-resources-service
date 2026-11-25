from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from .errors import InvalidTaskStateError

DOMAINS = frozenset({"skill", "mcp", "knowledge", "ontology", "memory", "model"})
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_ERROR_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")


class TaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    INPUT_REQUIRED = "input_required"
    CANCEL_REQUESTED = "cancel_requested"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    OUTCOME_UNKNOWN = "outcome_unknown"


class AttemptState(StrEnum):
    PREPARED = "PREPARED"
    SEND_AUTHORIZED = "SEND_AUTHORIZED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


def _required(value: str, name: str, maximum: int = 255) -> None:
    if not value or len(value) > maximum or value.strip() != value:
        raise ValueError(f"{name} must be non-empty, trimmed, and at most {maximum} characters")


def _scope_identifier(value: str, name: str) -> None:
    _required(value, name, 256)
    if _IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"invalid {name}")


def validate_owner(value: str) -> None:
    _required(value, "owner")


def _digest(value: str, name: str) -> None:
    if _DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be a lowercase SHA-256 digest")


def _optional_digest(value: str | None, name: str) -> None:
    if value is not None:
        _digest(value, name)


@dataclass(frozen=True)
class TaskKey:
    tenant_id: str
    caller_id: str
    task_id: UUID

    def __post_init__(self) -> None:
        _scope_identifier(self.tenant_id, "tenant_id")
        _scope_identifier(self.caller_id, "caller_id")


@dataclass(frozen=True)
class CreateTask:
    tenant_id: str
    caller_id: str
    credential_id: str
    authz_context_hash: str
    owner_digest: str
    domain: str
    operation: str
    idempotency_key: str
    request_hash: str
    deadline_at: datetime | None = None
    task_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        TaskKey(self.tenant_id, self.caller_id, self.task_id)
        _required(self.credential_id, "credential_id")
        _required(self.domain, "domain", 64)
        if self.domain not in DOMAINS:
            raise ValueError("unsupported task domain")
        _required(self.operation, "operation", 128)
        _digest(self.authz_context_hash, "authz_context_hash")
        _digest(self.owner_digest, "owner_digest")
        _digest(self.request_hash, "request_hash")
        if _IDEMPOTENCY_KEY.fullmatch(self.idempotency_key) is None:
            raise ValueError("idempotency_key contains unsupported characters")


@dataclass(frozen=True)
class Lease:
    key: TaskKey
    owner: str
    attempt: int
    lease_epoch: int
    fencing_epoch: int

    def __post_init__(self) -> None:
        validate_owner(self.owner)
        if self.attempt < 1 or self.lease_epoch < 1 or self.fencing_epoch < 1:
            raise ValueError("attempt and lease epochs must be positive")


@dataclass(frozen=True)
class TaskOutcome:
    status: TaskStatus
    result_ref: str | None = None
    result_digest: str | None = None
    error_code: str | None = None
    error_digest: str | None = None
    provider_request_id: str | None = None

    def __post_init__(self) -> None:
        if self.status not in {TaskStatus.SUCCEEDED, TaskStatus.FAILED, TaskStatus.CANCELLED}:
            raise ValueError("outcome must be succeeded, failed, or cancelled")
        result_fields = (self.result_ref, self.result_digest)
        error_fields = (self.error_code, self.error_digest)
        if self.status is TaskStatus.SUCCEEDED:
            if any(value is None for value in result_fields) or any(
                value is not None for value in error_fields
            ):
                raise ValueError("succeeded requires exactly a result reference and digest")
        elif self.status is TaskStatus.FAILED:
            if any(value is None for value in error_fields) or any(
                value is not None for value in result_fields
            ):
                raise ValueError("failed requires exactly an error code and digest")
        elif any(value is not None for value in (*result_fields, *error_fields)):
            raise ValueError("cancelled cannot have result or error fields")
        if self.result_ref is not None:
            _required(self.result_ref, "result_ref", 1024)
        _optional_digest(self.result_digest, "result_digest")
        _optional_digest(self.error_digest, "error_digest")
        if self.error_code is not None and _ERROR_CODE.fullmatch(self.error_code) is None:
            raise ValueError("error_code must be a controlled lowercase identifier")
        if self.provider_request_id is not None:
            _required(self.provider_request_id, "provider_request_id")


@dataclass(frozen=True)
class Resolution:
    outcome: TaskStatus
    evidence_digest: str
    provider_request_id: str | None = None

    def __post_init__(self) -> None:
        if self.outcome not in {TaskStatus.SUCCEEDED, TaskStatus.FAILED, TaskStatus.CANCELLED}:
            raise ValueError("resolution outcome must be succeeded, failed, or cancelled")
        _digest(self.evidence_digest, "evidence_digest")
        if self.provider_request_id is not None:
            _required(self.provider_request_id, "provider_request_id")


@dataclass(frozen=True)
class Task:
    tenant_id: str
    caller_id: str
    task_id: UUID
    credential_id: str
    authz_context_hash: str
    owner_digest: str
    domain: str
    operation: str
    idempotency_key: str
    request_hash: str
    status: TaskStatus
    attempt: int
    revision: int
    lease_owner: str | None
    lease_epoch: int
    fencing_epoch: int
    acquired_at: datetime | None
    expires_at: datetime | None
    heartbeat_at: datetime | None
    deadline_at: datetime | None
    result_ref: str | None
    result_digest: str | None
    error_code: str | None
    error_digest: str | None
    provider_request_id: str | None
    resolution_outcome: TaskStatus | None
    resolution_evidence_digest: str | None
    resolution_provider_request_id: str | None
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None

    @property
    def key(self) -> TaskKey:
        return TaskKey(self.tenant_id, self.caller_id, self.task_id)

    def current_lease(self) -> Lease:
        if self.lease_owner is None or self.attempt < 1:
            raise InvalidTaskStateError("task has no acquired lease")
        return Lease(self.key, self.lease_owner, self.attempt, self.lease_epoch, self.fencing_epoch)


@dataclass(frozen=True)
class TaskAttempt:
    tenant_id: str
    caller_id: str
    task_id: UUID
    attempt: int
    request_hash: str
    provider_idempotency_key: str
    state: AttemptState
    lease_owner: str
    lease_epoch: int
    fencing_epoch: int
    provider_request_id: str | None
    result_ref: str | None
    result_digest: str | None
    error_code: str | None
    error_digest: str | None
    created_at: datetime
    authorized_at: datetime | None
    completed_at: datetime | None
    recovered_at: datetime | None

    @property
    def key(self) -> TaskKey:
        return TaskKey(self.tenant_id, self.caller_id, self.task_id)
