"""领域单元：任务阶段进度往返、lease/终态不变量、检索模型、事件脱敏与幂等副本。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from knowledge.text.support import CALLER_A, NOW

from ars.domains.knowledge.domain import (
    CLEANUP_STAGES,
    INGEST_STAGES,
    AclRef,
    AclVisibility,
    FailedDocument,
    KnowledgeTask,
    RecordedHit,
    RetrievalGroup,
    RetrievalMode,
    RetrievalQuery,
    RetrievalRecord,
    ScoreKind,
    StageName,
    StageProgress,
    StageStatus,
    StoredResponse,
    TaskKind,
    TaskStatus,
    VersionCheck,
    document_aggregate,
    initial_stages,
    kb_aggregate,
    knowledge_event,
    progress_from_mapping,
    task_aggregate,
)
from ars.domains.knowledge.domain.tasks import MAX_BASIS_POINTS

DIGEST = "sha256:" + "c" * 64
KB_ID = UUID(int=20)
DOCUMENT_ID = UUID(int=21)
TASK_ID = UUID(int=22)
CHUNK_ID = UUID(int=23)
VERSION_ID = UUID(int=24)
LEASE = timedelta(seconds=60)
PARSE_WEIGHT = 2500
DEFAULT_TIMEOUT_MS = 3000
TRACE_ID_LENGTH = 32
LEASE_FIELDS = {
    "lease_owner": "worker-1",
    "acquired_at": NOW,
    "lease_expires_at": NOW,
    "heartbeat_at": NOW,
}


def _cleanup_task() -> KnowledgeTask:
    return _task(
        kind=TaskKind.CLEANUP, index_revision=None, stages=initial_stages(TaskKind.CLEANUP)
    )


def _task(**changes: Any) -> KnowledgeTask:
    fields: dict[str, Any] = {
        "caller": CALLER_A,
        "kb_id": KB_ID,
        "task_id": TASK_ID,
        "kind": TaskKind.INGEST,
        "document_ids": (DOCUMENT_ID,),
        "index_revision": 1,
        "status": TaskStatus.QUEUED,
        "request_hash": DIGEST,
        "owner_digest": DIGEST,
        "authz_context_hash": DIGEST,
        "attempt": 0,
        "deadline_at": NOW + timedelta(hours=1),
        "lease_owner": None,
        "lease_epoch": 0,
        "fencing_epoch": 0,
        "acquired_at": None,
        "lease_expires_at": None,
        "heartbeat_at": None,
        "started_at": None,
        "finished_at": None,
        "stages": initial_stages(TaskKind.INGEST),
        "failed_documents": (),
        "basis_points": 0,
        "result_ref": None,
        "error_code": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    return KnowledgeTask(**{**fields, **changes})


def _running(**changes: Any) -> KnowledgeTask:
    return _task(
        **{
            "status": TaskStatus.RUNNING,
            "attempt": 1,
            "lease_owner": "worker-1",
            "lease_epoch": 1,
            "fencing_epoch": 1,
            "acquired_at": NOW,
            "lease_expires_at": NOW + LEASE,
            "heartbeat_at": NOW,
            "started_at": NOW,
            **changes,
        }
    )


def _succeeded(**changes: Any) -> KnowledgeTask:
    task = _running()
    for name in INGEST_STAGES:
        task = task.with_stage(StageProgress(name=name, status=StageStatus.SUCCEEDED))
    return replace(
        task,
        status=TaskStatus.SUCCEEDED,
        lease_owner=None,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
        finished_at=NOW,
        result_ref="urn:ars:knowledge:task:done",
        **changes,
    )


def test_initial_stages_follow_task_kind() -> None:
    ingest = initial_stages(TaskKind.INGEST)
    cleanup = initial_stages(TaskKind.CLEANUP)
    assert tuple(stage.name for stage in ingest) == INGEST_STAGES
    assert tuple(stage.name for stage in cleanup) == CLEANUP_STAGES
    assert all(stage.status is StageStatus.PENDING and stage.processed == 0 for stage in ingest)
    assert cleanup[0].name is StageName.INDEX and cleanup[1].name is StageName.PUBLISH


def test_with_stage_accumulates_basis_points() -> None:
    task = _task()
    done = 0
    for weight, name in zip((2500, 2500, 2500, 2500), INGEST_STAGES, strict=True):
        task = task.with_stage(StageProgress(name=name, status=StageStatus.SUCCEEDED))
        done += weight
        assert task.basis_points == done
        assert task.stage(name).status is StageStatus.SUCCEEDED
    assert task.basis_points == MAX_BASIS_POINTS
    assert (
        task.with_stage(StageProgress(name=StageName.PARSE, status=StageStatus.RUNNING))
        .stage(StageName.PARSE)
        .status
        is StageStatus.RUNNING
    )


def test_progress_mapping_round_trips_including_failures() -> None:
    failed_document = FailedDocument(document_id=DOCUMENT_ID, error_code="object_unavailable")
    task = replace(
        _running(),
        stages=(
            StageProgress(name=StageName.PARSE, status=StageStatus.SUCCEEDED),
            StageProgress(name=StageName.CHUNK, status=StageStatus.RUNNING, processed=2, total=5),
            StageProgress(name=StageName.INDEX, status=StageStatus.PENDING),
            StageProgress(name=StageName.PUBLISH, status=StageStatus.PENDING),
        ),
        failed_documents=(failed_document,),
        basis_points=2500,
    )
    stages, failed, basis = progress_from_mapping(task.progress_mapping())
    assert stages == task.stages
    assert failed == (failed_document,)
    assert basis == PARSE_WEIGHT
    assert failed_document.to_mapping() == {
        "document_id": str(DOCUMENT_ID),
        "error_code": "object_unavailable",
    }
    assert stages[1].to_mapping() == {
        "name": "chunk",
        "status": "running",
        "processed": 2,
        "total": 5,
        "error_code": None,
    }


def test_progress_from_mapping_rejects_bad_shapes() -> None:
    valid = _task().progress_mapping()
    for broken in (
        {**valid, "stages": "nope"},
        {**valid, "failed_documents": {}},
        {**valid, "basis_points": MAX_BASIS_POINTS + 1},
        {**valid, "basis_points": True},
        {**valid, "stages": ["not-an-object"]},
        {**valid, "failed_documents": [42]},
        [],
    ):
        with pytest.raises((ValueError, TypeError, KeyError)):
            progress_from_mapping(cast(Mapping[str, object], broken))


def test_stage_progress_invariants() -> None:
    with pytest.raises(ValueError):
        StageProgress(name=StageName.INDEX, status=StageStatus.PENDING, processed=2, total=1)
    with pytest.raises(ValueError):
        StageProgress(name=StageName.INDEX, status=StageStatus.FAILED)
    with pytest.raises(ValueError):
        StageProgress(name=StageName.INDEX, status=StageStatus.SUCCEEDED, error_code="x")
    with pytest.raises(ValueError):
        StageProgress(name=StageName.INDEX, status=StageStatus.PENDING, processed=-1)
    with pytest.raises(ValueError):
        StageProgress(name=StageName.INDEX, status=StageStatus.PENDING, total=0)


def test_task_lease_invariants() -> None:
    assert _running().lease_owner == "worker-1"
    for changes in (
        {"status": TaskStatus.RUNNING, "lease_owner": None},
        {"lease_owner": "worker-1", "lease_expires_at": None},
        {"lease_owner": "worker-1", "acquired_at": None, "lease_expires_at": NOW},
        {"lease_owner": "worker-1", "heartbeat_at": None},
        LEASE_FIELDS,
        {"lease_epoch": -1},
        {"fencing_epoch": -1},
        {"attempt": -1},
    ):
        with pytest.raises(ValueError):
            _task(**changes)
    with pytest.raises(ValueError):
        replace(_running(), lease_owner="")


def test_task_terminal_invariants() -> None:
    succeeded = _succeeded()
    assert succeeded.finished_at == NOW and succeeded.result_ref is not None
    for changes in (
        {"result_ref": None},
        {"error_code": "x"},
        {"finished_at": None},
        LEASE_FIELDS,
    ):
        with pytest.raises(ValueError):
            replace(succeeded, **changes)
    failed = replace(
        _succeeded(), status=TaskStatus.FAILED, result_ref=None, error_code="object_unavailable"
    )
    assert failed.error_code == "object_unavailable"
    with pytest.raises(ValueError):
        replace(failed, error_code="not an identifier")
    with pytest.raises(ValueError):
        replace(failed, result_ref="x")
    with pytest.raises(ValueError):
        _task(finished_at=NOW)
    with pytest.raises(ValueError):
        _task(started_at=NOW)
    with pytest.raises(ValueError):
        _task(result_ref="x")


def test_task_kind_shape() -> None:
    with pytest.raises(ValueError):
        _task(document_ids=())
    with pytest.raises(ValueError):
        _task(document_ids=(DOCUMENT_ID, UUID(int=99)))
    with pytest.raises(ValueError):
        _task(index_revision=None)
    with pytest.raises(ValueError):
        _task(kind=TaskKind.CLEANUP)
    cleanup = _cleanup_task()
    assert cleanup.index_revision is None
    with pytest.raises(ValueError):
        _task(basis_points=MAX_BASIS_POINTS + 1)
    with pytest.raises(TypeError):
        _task(document_ids=("not-a-uuid",))  # type: ignore[arg-type]


def test_stage_lookup_rejects_unknown_stage() -> None:
    cleanup = _cleanup_task()
    with pytest.raises(ValueError):
        cleanup.stage(StageName.PARSE)
    with pytest.raises(ValueError):
        cleanup.with_stage(StageProgress(name=StageName.PARSE, status=StageStatus.SUCCEEDED))


def _visibility() -> AclVisibility:
    return AclVisibility.narrow(AclRef(), user=None, agent=None, session=None)


def test_retrieval_models_validate_ranges() -> None:
    query = RetrievalQuery(
        kb_id=KB_ID,
        index_revision=1,
        acl=_visibility(),
        query="needle",
        top_k=5,
        score_threshold=0.0,
        retrieval_mode=RetrievalMode.FULLTEXT,
        statement_timeout_ms=DEFAULT_TIMEOUT_MS,
    )
    assert query.statement_timeout_ms == DEFAULT_TIMEOUT_MS
    for changes in (
        {"index_revision": 0},
        {"query": "  "},
        {"query": "a\x00"},
        {"top_k": 0},
        {"top_k": 101},
        {"score_threshold": 1.5},
        {"statement_timeout_ms": 0},
    ):
        with pytest.raises(ValueError):
            replace(query, **changes)
    with pytest.raises(ValueError):
        VersionCheck(version_ids=(), acl=_visibility())
    with pytest.raises(ValueError):
        VersionCheck(version_ids=cast(Any, ("x",)), acl=_visibility())
    with pytest.raises(ValueError):
        RecordedHit(kb_id=KB_ID, index_revision=0, chunk_id=CHUNK_ID, score=0.5)
    with pytest.raises(ValueError):
        RecordedHit(kb_id=KB_ID, index_revision=1, chunk_id=CHUNK_ID, score=1.5)
    with pytest.raises(ValueError):
        RetrievalGroup(kb_id=KB_ID, index_revision=0, score_kind=ScoreKind.TS_RANK_CD, hits=())
    with pytest.raises(TypeError):
        RetrievalGroup(
            kb_id=KB_ID,
            index_revision=1,
            score_kind=ScoreKind.TS_RANK_CD,
            hits=cast(Any, (1,)),
        )


def test_retrieval_record_keeps_only_references() -> None:
    record = RetrievalRecord(
        caller=CALLER_A,
        record_id=UUID(int=30),
        query_digest=DIGEST,
        query_length=6,
        kb_ids=(KB_ID,),
        index_revisions={str(KB_ID): 1},
        filter={"user": None},
        top_k=5,
        score_threshold=0.0,
        retrieval_mode=RetrievalMode.FULLTEXT,
        score_kind=ScoreKind.TS_RANK_CD,
        hits=(RecordedHit(kb_id=KB_ID, index_revision=1, chunk_id=CHUNK_ID, score=0.5),),
        provider_id="builtin-knowledge",
        diagnostics={"second_check": "passed"},
        created_at=NOW,
    )
    assert record.hits[0].chunk_id == CHUNK_ID
    assert record.diagnostics == {"second_check": "passed"}
    assert record.filter == {"user": None}
    for changes in (
        {"query_digest": "abc"},
        {"query_length": 0},
        {"kb_ids": ()},
        {"top_k": 0},
        {"hits": ("x",)},
    ):
        with pytest.raises((ValueError, TypeError)):
            replace(record, **changes)


def test_knowledge_event_rejects_sensitive_payload() -> None:
    event = knowledge_event(
        CALLER_A, kb_aggregate(str(KB_ID)), "knowledge.kb.created", {"revision": 1}, occurred_at=NOW
    )
    assert event.aggregate.domain == "knowledge"
    assert event.aggregate.aggregate_id == f"kb:{KB_ID}"
    assert document_aggregate(str(DOCUMENT_ID)) == f"document:{DOCUMENT_ID}"
    assert task_aggregate(str(TASK_ID)) == f"task:{TASK_ID}"
    assert len(event.trace_id) == TRACE_ID_LENGTH
    assert set(event.trace_id) <= set("0123456789abcdef")
    for key in ("content", "query", "title", "token", "assertion", "object_key", "presigned_url"):
        with pytest.raises(ValueError):
            knowledge_event(CALLER_A, "kb:x", "knowledge.kb.updated", {key: "x"}, occurred_at=NOW)


def test_stored_response_validation() -> None:
    stored = StoredResponse(
        operation="create_knowledge_base",
        idempotency_key="key-1",
        request_hash=DIGEST,
        status_code=201,
        body={"kb_id": str(KB_ID)},
        principal_digest=DIGEST,
    )
    assert stored.body == {"kb_id": str(KB_ID)}
    for changes in (
        {"status_code": 99},
        {"idempotency_key": "bad key"},
        {"request_hash": "x"},
        {"body": [1]},
        {"principal_digest": "x"},
    ):
        with pytest.raises((ValueError, TypeError)):
            replace(stored, **changes)
