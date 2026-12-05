"""知识库任务：摄入（parse/chunk/index/publish 阶段）与清理，带 lease/fencing。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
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
from .enums import StageName, StageStatus, TaskKind, TaskStatus
from .scope import CallerScope

INGEST_STAGES = (StageName.PARSE, StageName.CHUNK, StageName.INDEX, StageName.PUBLISH)
CLEANUP_STAGES = (StageName.INDEX, StageName.PUBLISH)
MAX_BASIS_POINTS = 10_000
STAGE_WEIGHT = {
    StageName.PARSE: 2500,
    StageName.CHUNK: 2500,
    StageName.INDEX: 2500,
    StageName.PUBLISH: 2500,
}


@dataclass(frozen=True, slots=True)
class StageProgress:
    name: StageName
    status: StageStatus
    processed: int = 0
    total: int | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        require_instance(self.name, StageName, "name")
        require_instance(self.status, StageStatus, "status")
        ensure_positive(self.processed, "processed", allow_zero=True)
        if self.total is not None:
            ensure_positive(self.total, "total")
        if self.processed > (self.total if self.total is not None else self.processed):
            raise ValueError("processed must not exceed total")
        if (self.status is StageStatus.FAILED) != (self.error_code is not None):
            raise ValueError("error_code must be set exactly for a failed stage")

    def to_mapping(self) -> dict[str, object]:
        return {
            "name": self.name.value,
            "status": self.status.value,
            "processed": self.processed,
            "total": self.total,
            "error_code": self.error_code,
        }


@dataclass(frozen=True, slots=True)
class FailedDocument:
    document_id: UUID
    error_code: str

    def __post_init__(self) -> None:
        require_instance(self.document_id, UUID, "document_id")
        ensure_identifier(self.error_code, "error_code")

    def to_mapping(self) -> dict[str, object]:
        return {"document_id": str(self.document_id), "error_code": self.error_code}


def initial_stages(kind: TaskKind) -> tuple[StageProgress, ...]:
    names = INGEST_STAGES if kind is TaskKind.INGEST else CLEANUP_STAGES
    return tuple(StageProgress(name=name, status=StageStatus.PENDING) for name in names)


@dataclass(frozen=True, slots=True)
class KnowledgeTask:
    caller: CallerScope
    kb_id: UUID
    task_id: UUID
    kind: TaskKind
    document_ids: tuple[UUID, ...]
    index_revision: int | None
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
    stages: tuple[StageProgress, ...]
    failed_documents: tuple[FailedDocument, ...]
    basis_points: int
    result_ref: str | None
    error_code: str | None
    created_at: datetime
    updated_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        require_instance(self.kb_id, UUID, "kb_id")
        require_instance(self.task_id, UUID, "task_id")
        require_instance(self.kind, TaskKind, "kind")
        if not self.document_ids:
            raise ValueError("document_ids must not be empty")
        if any(not isinstance(document_id, UUID) for document_id in self.document_ids):
            raise TypeError("document_ids must contain UUIDs")
        if self.kind is TaskKind.INGEST:
            if len(self.document_ids) != 1 or self.index_revision is None:
                raise ValueError("an ingest task needs exactly one document and an index revision")
        elif self.index_revision is not None:
            raise ValueError("a cleanup task has no index revision")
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
        if not self.stages or any(not isinstance(stage, StageProgress) for stage in self.stages):
            raise ValueError("stages must be a non-empty tuple of StageProgress")
        if any(not isinstance(entry, FailedDocument) for entry in self.failed_documents):
            raise TypeError("failed_documents must contain FailedDocument entries")
        if not 0 <= self.basis_points <= MAX_BASIS_POINTS:
            raise ValueError("basis_points must be between 0 and 10000")
        ensure_aware(self.created_at, "created_at")
        ensure_optional_aware(self.updated_at, "updated_at")

    def stage(self, name: StageName) -> StageProgress:
        for stage in self.stages:
            if stage.name is name:
                return stage
        raise ValueError(f"stage {name.value} is not part of this task")

    def with_stage(self, stage: StageProgress) -> KnowledgeTask:
        self.stage(stage.name)
        stages = tuple(
            stage if existing.name is stage.name else existing for existing in self.stages
        )
        done = sum(
            STAGE_WEIGHT[item.name] for item in stages if item.status is StageStatus.SUCCEEDED
        )
        return replace_stages(self, stages=stages, basis_points=done)

    def progress_mapping(self) -> dict[str, object]:
        return {
            "stages": [stage.to_mapping() for stage in self.stages],
            "failed_documents": [entry.to_mapping() for entry in self.failed_documents],
            "basis_points": self.basis_points,
        }


def replace_stages(
    task: KnowledgeTask, *, stages: tuple[StageProgress, ...], basis_points: int
) -> KnowledgeTask:
    return replace(task, stages=stages, basis_points=basis_points)


def _ensure_lease(task: KnowledgeTask) -> None:
    times = (task.acquired_at, task.lease_expires_at, task.heartbeat_at)
    if task.lease_owner is None:
        if any(value is not None for value in times):
            raise ValueError("lease times must be null when lease_owner is null")
    else:
        ensure_nonempty(task.lease_owner, "lease_owner")
        for value, name in zip(
            times, ("acquired_at", "lease_expires_at", "heartbeat_at"), strict=True
        ):
            if value is None:
                raise ValueError(f"{name} must be set when lease_owner is set")
            ensure_aware(value, name)
    ensure_positive(task.lease_epoch, "lease_epoch", allow_zero=True)
    ensure_positive(task.fencing_epoch, "fencing_epoch", allow_zero=True)
    if (task.status is TaskStatus.RUNNING) != (task.lease_owner is not None):
        raise ValueError("only a running task may hold a lease")


def _ensure_terminal(task: KnowledgeTask) -> None:
    terminal = task.status in (TaskStatus.SUCCEEDED, TaskStatus.FAILED)
    if terminal != (task.finished_at is not None):
        raise ValueError("finished_at must be set exactly for a terminal task")
    ensure_optional_aware(task.finished_at, "finished_at")
    ensure_optional_aware(task.started_at, "started_at")
    if (task.status is TaskStatus.QUEUED) != (task.started_at is None):
        raise ValueError("started_at must be set exactly when the task has started")
    if task.status is TaskStatus.SUCCEEDED:
        ensure_nonempty(task.result_ref or "", "result_ref")
        if task.error_code is not None:
            raise ValueError("error_code must be null for a succeeded task")
    elif task.status is TaskStatus.FAILED:
        ensure_identifier(task.error_code or "task_failed", "error_code")
        if task.result_ref is not None:
            raise ValueError("result_ref must be null for a failed task")
    elif task.result_ref is not None or task.error_code is not None:
        raise ValueError("result_ref and error_code must be null before the task finishes")


def progress_from_mapping(
    value: Mapping[str, object],
) -> tuple[tuple[StageProgress, ...], tuple[FailedDocument, ...], int]:
    """还原持久化的 progress JSON；形状非法即失败关闭。"""

    progress = ensure_json_object(value, "progress")
    raw_stages = progress.get("stages")
    raw_failed = progress.get("failed_documents")
    basis = progress.get("basis_points")
    if not isinstance(raw_stages, list) or not isinstance(raw_failed, list):
        raise ValueError("progress stages and failed_documents must be arrays")
    if isinstance(basis, bool) or not isinstance(basis, int) or not 0 <= basis <= MAX_BASIS_POINTS:
        raise ValueError("progress basis_points must be between 0 and 10000")
    stages = tuple(
        StageProgress(
            name=StageName(str(item["name"])),
            status=StageStatus(str(item["status"])),
            processed=int(item.get("processed", 0)),
            total=None if item.get("total") is None else int(item["total"]),
            error_code=None if item.get("error_code") is None else str(item["error_code"]),
        )
        for item in raw_stages
        if isinstance(item, dict)
    )
    failed = tuple(
        FailedDocument(
            document_id=UUID(str(item["document_id"])), error_code=str(item["error_code"])
        )
        for item in raw_failed
        if isinstance(item, dict)
    )
    if len(stages) != len(raw_stages) or len(failed) != len(raw_failed):
        raise ValueError("progress entries must be objects")
    return stages, failed, basis
