"""记忆任务与导出产物模型。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import cast
from uuid import UUID

from ._validation import (
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_nonempty,
    ensure_optional_aware,
    ensure_positive,
    require_instance,
)
from .enums import ExternalCleanup, TaskKind, TaskStatus
from .scope import CallerScope

MAX_LEASE_SECONDS = 3600


def validate_lease_seconds(lease_seconds: object) -> int:
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int):
        raise ValueError("lease_seconds must be an integer")
    if not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
        raise ValueError("lease_seconds must be between 1 and 3600")
    return lease_seconds


@dataclass(frozen=True, slots=True)
class MemoryTask:
    caller: CallerScope
    space_id: str
    task_id: UUID
    kind: TaskKind
    status: TaskStatus
    request_hash: str
    owner_digest: str
    authz_context_hash: str
    attempt: int
    deadline_at: datetime
    lease_owner: str | None
    lease_epoch: int
    fencing_epoch: int
    acquired_at: datetime | None
    lease_expires_at: datetime | None
    heartbeat_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    external_cleanup: ExternalCleanup
    result_ref: str | None
    error_code: str | None
    max_items: int | None
    created_at: datetime
    updated_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.task_id, UUID, "task_id")
        require_instance(self.kind, TaskKind, "kind")
        require_instance(self.status, TaskStatus, "status")
        for value, name in (
            (self.request_hash, "request_hash"),
            (self.owner_digest, "owner_digest"),
            (self.authz_context_hash, "authz_context_hash"),
        ):
            ensure_digest(value, name)
        ensure_positive(self.attempt, "attempt", allow_zero=True)
        ensure_aware(self.deadline_at, "deadline_at")
        _ensure_lease(self)
        _ensure_terminal(self)
        require_instance(self.external_cleanup, ExternalCleanup, "external_cleanup")
        confirmed = self.external_cleanup is ExternalCleanup.CONFIRMED
        if confirmed and self.status not in (TaskStatus.SUCCEEDED, TaskStatus.FAILED):
            raise ValueError("confirmed cleanup requires a terminal task")
        if self.max_items is not None:
            ensure_positive(self.max_items, "max_items")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")


@dataclass(frozen=True, slots=True)
class ReconciliationLease:
    caller: CallerScope
    space_id: str
    task_id: UUID
    owner: str
    epoch: int
    acquired_at: datetime
    lease_expires_at: datetime
    heartbeat_at: datetime
    deadline_at: datetime
    finished_at: datetime | None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.task_id, UUID, "task_id")
        ensure_nonempty(self.owner, "owner")
        ensure_positive(self.epoch, "epoch")
        for value, name in (
            (self.acquired_at, "acquired_at"),
            (self.lease_expires_at, "lease_expires_at"),
            (self.heartbeat_at, "heartbeat_at"),
            (self.deadline_at, "deadline_at"),
        ):
            ensure_aware(value, name)
        ensure_optional_aware(self.finished_at, "finished_at")
        if not self.acquired_at < self.lease_expires_at <= self.deadline_at:
            raise ValueError("reconciliation lease window must be inside task deadline")
        if self.heartbeat_at < self.acquired_at or self.heartbeat_at > self.lease_expires_at:
            raise ValueError("heartbeat_at must be within the reconciliation lease window")
        if self.lease_expires_at - self.acquired_at > timedelta(seconds=MAX_LEASE_SECONDS):
            raise ValueError("reconciliation lease duration must not exceed 3600 seconds")
        finished = self.finished_at
        if finished is not None and not self.heartbeat_at <= finished < self.lease_expires_at:
            raise ValueError("finished_at must be within the live reconciliation lease window")


@dataclass(frozen=True, slots=True)
class ExportArtifact:
    caller: CallerScope
    space_id: str
    task_id: UUID
    document: Mapping[str, object]
    byte_size: int
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.task_id, UUID, "task_id")
        object.__setattr__(self, "document", ensure_json_object(self.document, "document"))
        ensure_positive(self.byte_size, "byte_size", allow_zero=True)
        ensure_aware(self.created_at, "created_at")


def _ensure_lease(task: MemoryTask) -> None:
    lease_times: tuple[datetime, datetime, datetime] | None = None
    if task.lease_owner is None:
        if any(
            value is not None
            for value in (task.acquired_at, task.lease_expires_at, task.heartbeat_at)
        ):
            raise ValueError("lease times must be null when lease_owner is null")
    else:
        ensure_nonempty(task.lease_owner, "lease_owner")
        raw_times = (task.acquired_at, task.lease_expires_at, task.heartbeat_at)
        names = ("acquired_at", "lease_expires_at", "heartbeat_at")
        for value, name in zip(raw_times, names, strict=True):
            if value is None:
                raise ValueError(f"{name} must be set when lease_owner is set")
            ensure_aware(value, name)
        lease_times = cast(tuple[datetime, datetime, datetime], raw_times)
    ensure_positive(task.lease_epoch, "lease_epoch", allow_zero=True)
    ensure_positive(task.fencing_epoch, "fencing_epoch", allow_zero=True)
    if (task.status == TaskStatus.RUNNING) != (task.lease_owner is not None):
        raise ValueError("only a running task may hold a lease")
    if lease_times is not None:
        _ensure_lease_window(task, *lease_times)


def _ensure_lease_window(
    task: MemoryTask,
    acquired_at: datetime,
    lease_expires_at: datetime,
    heartbeat_at: datetime,
) -> None:
    if lease_expires_at <= acquired_at:
        raise ValueError("lease_expires_at must be later than acquired_at")
    if lease_expires_at > task.deadline_at:
        raise ValueError("lease_expires_at must not exceed deadline_at")
    if heartbeat_at < acquired_at or heartbeat_at > lease_expires_at:
        raise ValueError("heartbeat_at must be within the lease window")
    if lease_expires_at - acquired_at > timedelta(seconds=MAX_LEASE_SECONDS):
        raise ValueError("lease duration must not exceed 3600 seconds")


def _ensure_terminal(task: MemoryTask) -> None:
    terminal = task.status in (TaskStatus.SUCCEEDED, TaskStatus.FAILED)
    if terminal != (task.finished_at is not None):
        raise ValueError("finished_at must be set exactly for a terminal task")
    ensure_optional_aware(task.finished_at, "finished_at")
    ensure_optional_aware(task.started_at, "started_at")
    if (task.status is TaskStatus.QUEUED and task.started_at is not None) or (
        task.status is TaskStatus.RUNNING and task.started_at is None
    ):
        raise ValueError("started_at must be set exactly when the task has started")
    if task.status == TaskStatus.SUCCEEDED:
        ensure_nonempty(task.result_ref or "", "result_ref")
        if task.error_code is not None:
            raise ValueError("error_code must be null for a succeeded task")
    elif task.status == TaskStatus.FAILED:
        ensure_nonempty(task.error_code or "", "error_code")
        if task.result_ref is not None:
            raise ValueError("result_ref must be null for a failed task")
    elif task.result_ref is not None or task.error_code is not None:
        raise ValueError("result_ref and error_code must be null before the task finishes")
