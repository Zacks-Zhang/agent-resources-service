"""服务层直调（主线程）：知识库/索引版本/任务的幂等与失败分支、幂等原语、后台调度日志与清理守卫。"""

from __future__ import annotations

import logging
from dataclasses import replace
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from knowledge.text.fakes import items, sub
from knowledge.text.harness import HarnessOptions, KnowledgeStack, build_stack
from knowledge.text.principals import caller_only_principal
from knowledge.text.runtime import KnowledgePostgres
from knowledge.text.support import CALLER_A, NOW, query_rows
from sqlalchemy import text

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.kb_commands import (
    KnowledgeBaseCreate,
    KnowledgeBasePatch,
    RetrievalSettings,
    active_base_for_update,
)
from ars.domains.knowledge.application.services import ApplicationKnowledgeServices
from ars.domains.knowledge.application.task_views import task_error_view, task_view
from ars.domains.knowledge.application.tasks import TaskSpec, queued_task
from ars.domains.knowledge.application.unit_of_work import (
    CommandResult,
    IdempotencySlot,
    IdempotentCommand,
    ensure_idempotency_key,
    execute_idempotent,
    open_idempotency,
)
from ars.domains.knowledge.domain import (
    ChunkingConfig,
    IndexConfig,
    MimeKind,
    RetrievalMode,
    StageName,
    StageProgress,
    StageStatus,
    TaskKind,
    TaskStatus,
)
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    IdempotencyConflict,
    IdempotencyKeyRequired,
    IndexRevisionConflict,
    InvalidRequest,
    KnowledgeBaseNotActive,
    KnowledgeBaseNotFound,
    RevisionConflict,
    TaskNotFound,
    TaskNotRetryable,
)
from ars.domains.knowledge.domain.events import knowledge_event
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork
from ars.domains.knowledge.providers.capabilities import CAPABILITIES, ProviderCapabilities

pytestmark = pytest.mark.asyncio

ABSENT = UUID(int=801)
CREATE = KnowledgeBaseCreate(
    "服务层知识库", RetrievalSettings(RetrievalMode.FULLTEXT, 10), IndexConfig()
)
OTHER = KnowledgeBaseCreate(
    "另一个名字", RetrievalSettings(RetrievalMode.FULLTEXT, 5), IndexConfig()
)
CHANGED_CONFIG = IndexConfig(chunking=ChunkingConfig(max_chars=256, overlap_chars=16))
DIGEST = "sha256:" + "a" * 64
SECOND_REVISION = 2
PATCHED_TOP_K = 5


async def _kb(stack: KnowledgeStack, principal: Any) -> UUID:
    created = await stack.services.bases.create(principal, CREATE, idempotency_key="kb-1")
    assert created.status_code == HTTPStatus.CREATED and created.replayed is False
    return UUID(str(created.body["kb_id"]))


async def test_knowledge_base_create_capabilities_and_patch_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    replay = await stack.services.bases.create(principal, CREATE, idempotency_key="kb-1")
    assert replay.replayed is True
    with pytest.raises(IdempotencyConflict):
        await stack.services.bases.create(principal, OTHER, idempotency_key="kb-1")
    assert (await stack.services.bases.capabilities(principal, kb_id))["kb"] is not None
    with pytest.raises(KnowledgeBaseNotFound):
        await stack.services.bases.capabilities(principal, ABSENT)
    patched = await stack.services.bases.patch(
        principal,
        kb_id,
        KnowledgeBasePatch(
            expected_revision=1, name=None, retrieval=RetrievalSettings(RetrievalMode.FULLTEXT, 5)
        ),
        idempotency_key="patch-1",
    )
    assert sub(sub(patched.body, "retrieval"), "default_top_k") == PATCHED_TOP_K
    assert patched.body["revision"] == SECOND_REVISION
    replayed = await stack.services.bases.patch(
        principal,
        kb_id,
        KnowledgeBasePatch(
            expected_revision=1, name=None, retrieval=RetrievalSettings(RetrievalMode.FULLTEXT, 5)
        ),
        idempotency_key="patch-1",
    )
    assert replayed.replayed is True
    with pytest.raises(RevisionConflict) as conflict:
        await stack.services.bases.patch(
            principal,
            kb_id,
            KnowledgeBasePatch(expected_revision=1, name="过期", retrieval=None),
            idempotency_key="patch-2",
        )
    assert conflict.value.details["current_revision"] == SECOND_REVISION
    with pytest.raises(KnowledgeBaseNotFound):
        await stack.services.bases.patch(
            principal,
            ABSENT,
            KnowledgeBasePatch(expected_revision=1, name="x", retrieval=None),
            idempotency_key="patch-3",
        )
    await stack.services.bases.delete(principal, kb_id, idempotency_key="del-1")
    with pytest.raises(KnowledgeBaseNotActive):
        await stack.services.bases.patch(
            principal,
            kb_id,
            KnowledgeBasePatch(expected_revision=3, name="x", retrieval=None),
            idempotency_key="patch-4",
        )


async def test_unsupported_retrieval_mode_is_a_capability_error(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    limited = type(stack.services.bases)(
        uow=stack.services.bases._uow,
        clock=stack.clock,
        scheduler=cast(Any, stack.services),
        cursor_key=b"0123456789abcdef0123456789abcdef",
        capabilities=_limited_capabilities(),
    )
    with pytest.raises(CapabilityUnsupported):
        await limited.create(principal, CREATE, idempotency_key="kb-limited")


def _limited_capabilities() -> ProviderCapabilities:
    return replace(CAPABILITIES, retrieval_modes=())


async def test_index_revision_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    with pytest.raises(IndexRevisionConflict):
        await stack.services.bases.create_index_revision(
            principal, kb_id, IndexConfig(), idempotency_key="ir-same"
        )
    created = await stack.services.bases.create_index_revision(
        principal, kb_id, CHANGED_CONFIG, idempotency_key="ir-2"
    )
    assert created.status_code == HTTPStatus.CREATED
    assert created.body["index_revision"] == SECOND_REVISION
    replay = await stack.services.bases.create_index_revision(
        principal, kb_id, CHANGED_CONFIG, idempotency_key="ir-2"
    )
    assert replay.replayed is True
    listed = await stack.services.bases.list_index_revisions(principal, kb_id)
    assert [item["index_revision"] for item in items(listed, "index_revisions")] == [1, 2]
    with pytest.raises(KnowledgeBaseNotFound):
        await stack.services.bases.list_index_revisions(principal, ABSENT)
    with pytest.raises(KnowledgeBaseNotFound):
        await stack.services.bases.create_index_revision(
            principal, ABSENT, CHANGED_CONFIG, idempotency_key="ir-3"
        )
    await stack.services.bases.delete(principal, kb_id, idempotency_key="del-1")
    with pytest.raises(KnowledgeBaseNotActive):
        await stack.services.bases.create_index_revision(
            principal, kb_id, CHANGED_CONFIG, idempotency_key="ir-4"
        )


async def test_delete_knowledge_base_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    with pytest.raises(KnowledgeBaseNotFound):
        await stack.services.bases.delete(principal, ABSENT, idempotency_key="del-x")
    deleted = await stack.services.bases.delete(principal, kb_id, idempotency_key="del-1")
    assert deleted.body["status"] == "deleted"
    replay = await stack.services.bases.delete(principal, kb_id, idempotency_key="del-1")
    assert replay.replayed is True and replay.body == deleted.body


async def test_active_base_guard(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    uow = PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)
    async with uow(CALLER_A) as tx:
        assert (await active_base_for_update(tx, CALLER_A, kb_id)).kb_id == kb_id
        with pytest.raises(KnowledgeBaseNotFound):
            await active_base_for_update(tx, CALLER_A, ABSENT)
    await stack.services.bases.delete(principal, kb_id, idempotency_key="del-1")
    async with uow(CALLER_A) as tx:
        with pytest.raises(KnowledgeBaseNotActive):
            await active_base_for_update(tx, CALLER_A, kb_id)


async def test_idempotency_primitives(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    uow = PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)
    with pytest.raises(IdempotencyKeyRequired):
        ensure_idempotency_key(None)
    with pytest.raises(InvalidRequest):
        ensure_idempotency_key("bad key")
    assert ensure_idempotency_key("ok-1") == "ok-1"
    command = IdempotentCommand("op", "k-1", {"a": 1}, principal.owner_digest)
    async with uow(CALLER_A) as tx:
        opened = await open_idempotency(tx, CALLER_A, command)
        assert isinstance(opened, IdempotencySlot)
        committed = await opened.commit(CommandResult(200, {"done": True}, False))
        assert committed.replayed is False
    async with uow(CALLER_A) as tx:
        replay = await open_idempotency(tx, CALLER_A, command)
        assert isinstance(replay, CommandResult) and replay.replayed is True
        with pytest.raises(IdempotencyConflict):
            await open_idempotency(tx, CALLER_A, replace(command, request={"a": 2}))
        executed = await execute_idempotent(tx, CALLER_A, command, _result)
        assert executed.replayed is True


async def _result() -> CommandResult:
    return CommandResult(200, {"done": True}, False)


async def test_task_views_errors_and_retry_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    spec = TaskSpec(kb_id, TaskKind.CLEANUP, (UUID(int=880),), None, DIGEST, NOW)
    task = queued_task(CALLER_A, principal, spec=spec)
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        await tx.tasks.insert(task)
    with pytest.raises(TaskNotFound):
        await stack.services.tasks.get(principal, ABSENT)
    with pytest.raises(TaskNotRetryable):
        await stack.services.tasks.retry(principal, task.task_id, idempotency_key="retry-1")
    with pytest.raises(TaskNotFound):
        await stack.services.tasks.retry(principal, ABSENT, idempotency_key="retry-2")
    failed = replace(
        task,
        status=TaskStatus.FAILED,
        error_code="object_cleanup_failed",
        finished_at=NOW,
        started_at=NOW,
        attempt=1,
        lease_owner=None,
    )
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        claimed = await tx.tasks.claim(CALLER_A, task.task_id, owner="w", now=NOW)
        assert claimed is not None
        view = task_view(claimed)
        assert sub(sub(view, "lease"), "lease_owner") == "w"
        await tx.tasks.save(
            CALLER_A,
            replace(
                claimed,
                status=TaskStatus.FAILED,
                error_code="object_cleanup_failed",
                finished_at=NOW,
                lease_owner=None,
                acquired_at=None,
                lease_expires_at=None,
                heartbeat_at=None,
            ),
            owner="w",
        )
    retried = await stack.services.tasks.retry(principal, task.task_id, idempotency_key="retry-3")
    assert retried.task_id != task.task_id and retried.result.replayed is False
    replay = await stack.services.tasks.retry(principal, task.task_id, idempotency_key="retry-3")
    assert replay.result.replayed is True
    assert replay.result.body["task_id"] == str(retried.task_id)
    # Location 由 AcceptedTask.task_id 生成：重放必须指向新任务，而不是被重试的旧 failed 任务。
    assert replay.task_id == retried.task_id
    assert task_error_view(failed)["retryable"] is True
    assert (
        task_error_view(replace(failed, error_code="document_encoding_unsupported"))["status"]
        == HTTPStatus.UNPROCESSABLE_ENTITY
    )
    assert (
        task_error_view(replace(failed, error_code="something_else"))["status"]
        == HTTPStatus.INTERNAL_SERVER_ERROR
    )


async def test_background_scheduler_logs_only_the_exception_type(
    knowledge_postgres: KnowledgePostgres, caplog: pytest.LogCaptureFixture
) -> None:
    services = build_stack(knowledge_postgres, HarnessOptions(schedule_background=True)).services
    assert isinstance(services, ApplicationKnowledgeServices)
    secret = "s3cr3t-body"

    async def failing_run(*args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise RuntimeError(secret)

    services.worker.run_once = failing_run  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        services.schedule(CALLER_A, ABSENT)
        await list(services._background)[0]
    assert "RuntimeError" in caplog.text and secret not in caplog.text


async def test_cleanup_task_referencing_a_missing_document_fails_closed(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    document = await stack.services.documents.create_from_text(
        principal, kb_id, _text_command("清理守卫"), idempotency_key="doc-1"
    )
    document_id = UUID(str(document.body["document_id"]))
    await stack.services.documents.delete(principal, document_id, idempotency_key="del-1")
    rows = await query_rows(
        stack.postgres, "SELECT task_id FROM knowledge.knowledge_tasks WHERE kind = 'cleanup'"
    )
    task_id = UUID(str(rows[0][0]))
    async with stack.postgres.admin_engine.begin() as connection:
        await connection.execute(
            text("DELETE FROM knowledge.chunks WHERE document_id = :document_id"),
            {"document_id": document_id},
        )
        await connection.execute(
            text("DELETE FROM knowledge.document_versions WHERE document_id = :document_id"),
            {"document_id": document_id},
        )
        await connection.execute(
            text("DELETE FROM knowledge.documents WHERE document_id = :document_id"),
            {"document_id": document_id},
        )
    with pytest.raises(ValueError, match="missing document"):
        await stack.services.worker.run_once(CALLER_A, task_id, owner="cleanup-guard")
    assert await query_rows(stack.postgres, "SELECT count(*) FROM knowledge.knowledge_events") != []
    assert StageProgress(StageName.INDEX, StageStatus.PENDING).total is None
    assert knowledge_event(
        CALLER_A, "kb:x", "knowledge.kb.updated", {"revision": 1}, occurred_at=NOW
    )


def _text_command(title: str) -> DocumentTextCreate:
    return DocumentTextCreate(title, MimeKind.TEXT_PLAIN, "清理守卫 正文")
