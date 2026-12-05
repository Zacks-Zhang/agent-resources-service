"""服务层直调（主线程）：worker 的加载/索引/发布失败分支与检索计划、二次校验、上下文和超时识别。"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, cast
from uuid import UUID

import asyncpg
import pytest
from knowledge.text.fakes import active_document, items, sub
from knowledge.text.harness import KnowledgeStack, object_store
from knowledge.text.principals import caller_only_principal
from knowledge.text.support import CALLER_A, NOW
from sqlalchemy import text

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.ingestion import KnowledgeWorker
from ars.domains.knowledge.application.kb_commands import KnowledgeBaseCreate, RetrievalSettings
from ars.domains.knowledge.application.retrieval import (
    RetrievalRequest,
    RetrievalService,
    canceled_by_timeout,
)
from ars.domains.knowledge.application.worker_support import (
    Prepared,
    required_cleanup_task,
    required_index_revision,
)
from ars.domains.knowledge.domain import (
    AclRef,
    AclVisibility,
    ChunkingConfig,
    IndexConfig,
    MimeKind,
    RetrievalGroup,
    RetrievalMode,
    RetrievalQuery,
    ScoreKind,
    StageName,
    TaskStatus,
)
from ars.domains.knowledge.domain.errors import (
    DocumentNotFound,
    IndexNotReady,
    IndexRevisionNotFound,
    KnowledgeBaseNotFound,
    KnowledgeUnavailable,
)
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork
from ars.domains.knowledge.providers.parsing import parse_and_chunk

pytestmark = pytest.mark.asyncio

TEXT = "发布 正文"
NEEDLE = "发布"
ABSENT_REVISION = 99
MISSING_VERSION = 5
SECOND_REVISION = 2
CHAIN_DEPTH = 9


async def _published(
    stack: KnowledgeStack, principal: Any, *, key: str
) -> tuple[UUID, dict[str, Any]]:
    kb = (
        await stack.services.bases.create(
            principal,
            KnowledgeBaseCreate(
                f"worker 知识库 {key}", RetrievalSettings(RetrievalMode.FULLTEXT, 10), IndexConfig()
            ),
            idempotency_key=f"kb-{key}",
        )
    ).body
    kb_id = UUID(str(kb["kb_id"]))
    document = await stack.services.documents.create_from_text(
        principal,
        kb_id,
        DocumentTextCreate(f"文档 {key}", MimeKind.TEXT_PLAIN, TEXT),
        idempotency_key=f"doc-{key}",
    )
    return kb_id, cast(dict[str, Any], document.body)


async def _ingest(stack: KnowledgeStack, principal: Any, document: Any, *, key: str) -> Any:
    return await stack.services.documents.ingest(
        principal, UUID(str(document["document_id"])), idempotency_key=f"ingest-{key}"
    )


async def _sql(stack: KnowledgeStack, statement: str, **params: Any) -> None:
    async with stack.postgres.admin_engine.begin() as connection:
        await connection.execute(text(statement), params)


async def test_worker_reports_missing_version_or_revision(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    _, document = await _published(stack, principal, key="version")
    await _sql(
        stack,
        "UPDATE knowledge.documents SET current_version = :version "
        "WHERE document_id = :document_id",
        version=MISSING_VERSION,
        document_id=UUID(str(document["document_id"])),
    )
    task = await _ingest(stack, principal, document, key="version")
    result = await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")
    assert result is not None and result.status is TaskStatus.FAILED
    assert result.error_code == "document_version_not_found"
    _, other = await _published(stack, principal, key="revision")
    other_task = await _ingest(stack, principal, other, key="revision")
    await _sql(
        stack,
        "UPDATE knowledge.knowledge_tasks SET index_revision = :revision WHERE task_id = :task_id",
        revision=ABSENT_REVISION,
        task_id=other_task.task_id,
    )
    failed = await stack.services.worker.run_once(CALLER_A, other_task.task_id, owner="w")
    assert failed is not None and failed.error_code == "index_revision_not_found"


class FaultyChunks:
    def __init__(self, error: Exception) -> None:
        self.error = error

    async def insert_many(self, *args: Any, **kwargs: Any) -> int:
        del args, kwargs
        raise self.error


class _FaultySession:
    def __init__(self, inner: Any, chunks: Any) -> None:
        self._inner = inner
        self.chunks = chunks

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class FaultyUnitOfWork:
    """包裹真实 UoW：只替换 chunks 仓储，其余仓储与事务边界保持真实。"""

    def __init__(self, inner: Any, chunks: Any) -> None:
        self._inner = inner
        self._chunks = chunks

    def __call__(self, scope: Any) -> Any:
        inner = self._inner(scope)
        chunks = self._chunks

        class _Context:
            async def __aenter__(self) -> Any:
                return _FaultySession(await inner.__aenter__(), chunks)

            async def __aexit__(self, *exc: Any) -> Any:
                return await inner.__aexit__(*exc)

        return _Context()


async def test_worker_index_failure_is_a_stable_document_failure(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    _, document = await _published(stack, principal, key="index")
    task = await _ingest(stack, principal, document, key="index")
    worker = KnowledgeWorker(
        uow=FaultyUnitOfWork(
            PostgresKnowledgeUnitOfWork(stack.postgres.app_factory),
            FaultyChunks(RuntimeError("boom")),
        ),
        clock=stack.clock,
        objects=object_store(stack.postgres),
    )
    result = await worker.run_once(CALLER_A, task.task_id, owner="w")
    assert result is not None and result.status is TaskStatus.FAILED
    assert result.error_code == "index_failed"
    assert result.stage(StageName.INDEX).status.value == "failed"


async def test_worker_publish_requires_the_previous_revision_row(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _published(stack, principal, key="publish")
    await stack.services.bases.create_index_revision(
        principal, kb_id, IndexConfig(ChunkingConfig(256, 16)), idempotency_key="ir-2"
    )
    await _sql(
        stack,
        "UPDATE knowledge.knowledge_bases SET published_index_revision = 1 WHERE kb_id = :kb_id",
        kb_id=kb_id,
    )
    await _sql(
        stack,
        "DELETE FROM knowledge.index_revisions WHERE index_revision = 1 AND kb_id = :kb_id",
        kb_id=kb_id,
    )
    task = await _ingest(stack, principal, document, key="publish")
    with pytest.raises(IndexRevisionNotFound):
        await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")


async def test_worker_guards_for_missing_index_revision_and_parse_marking(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    _, document = await _published(stack, principal, key="guards")
    document_id = UUID(str(document["document_id"]))
    task = await _ingest(stack, principal, document, key="guards")
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        claimed = await tx.tasks.claim(CALLER_A, task.task_id, owner="w", now=NOW)
        versions = await tx.documents.list_versions(CALLER_A, document_id)
    assert claimed is not None and len(versions) == 1
    prepared = Prepared(versions[0], (), IndexConfig())
    with pytest.raises(ValueError, match="index revision"):
        await stack.services.worker._index(
            CALLER_A, replace(claimed, index_revision=None), "w", prepared
        )

    class _NoDocuments:
        async def get(self, *args: Any, **kwargs: Any) -> None:
            del args, kwargs

        async def list_versions(self, *args: Any, **kwargs: Any) -> list[Any]:
            del args, kwargs
            return []

    class _MarkSession:
        documents = _NoDocuments()

    await KnowledgeWorker._mark_parse_failed(cast(Any, _MarkSession()), CALLER_A, document_id)
    drafts = parse_and_chunk(TEXT, MimeKind.TEXT_PLAIN, IndexConfig())
    assert len(drafts) == 1 and drafts[0].content == TEXT


async def test_retrieval_plan_errors(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _published(stack, principal, key="plan")
    task = await _ingest(stack, principal, document, key="plan")
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")
    retrieval = stack.services.retrieval
    await stack.services.bases.create_index_revision(
        principal, kb_id, IndexConfig(ChunkingConfig(256, 16)), idempotency_key="ir-2"
    )
    with pytest.raises(IndexRevisionNotFound):
        await retrieval.query(principal, _request([kb_id], index_revision=ABSENT_REVISION))
    with pytest.raises(IndexNotReady):
        await retrieval.query(principal, _request([kb_id], index_revision=SECOND_REVISION))
    await stack.services.bases.delete(principal, kb_id, idempotency_key="del-plan")
    with pytest.raises(KnowledgeBaseNotFound):
        await retrieval.query(principal, _request([kb_id]))
    with pytest.raises(KnowledgeBaseNotFound):
        await retrieval.query(principal, _request([UUID(str(document["document_id"]))]))


async def test_second_check_drops_hits_that_are_no_longer_visible(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _published(stack, principal, key="drop")
    task = await _ingest(stack, principal, document, key="drop")
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")
    inner = PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)

    class _InvisibleSearch:
        def __init__(self, real: Any) -> None:
            self._real = real

        def __getattr__(self, name: str) -> Any:
            return getattr(self._real, name)

        async def visible_version_ids(self, *args: Any, **kwargs: Any) -> tuple[Any, ...]:
            del args, kwargs
            return ()

    class _DroppingSession:
        def __init__(self, session: Any) -> None:
            self._session = session
            self.search = _InvisibleSearch(session.search)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._session, name)

    class _DroppingUnitOfWork:
        def __call__(self, scope: Any) -> Any:
            context = inner(scope)

            class _Context:
                async def __aenter__(self) -> Any:
                    return _DroppingSession(await context.__aenter__())

                async def __aexit__(self, *exc: Any) -> Any:
                    return await context.__aexit__(*exc)

            return _Context()

    dropping = RetrievalService(uow=_DroppingUnitOfWork(), clock=stack.clock, timeout_ms=3000)
    page = await dropping.query(principal, _request([kb_id]))
    assert sub(sub(page, "provider_diagnostics"), "second_check") == "dropped:1"
    assert [sub(group, "hits") for group in items(page, "groups")] == [[]]
    async with stack.postgres.admin_engine.connect() as connection:
        diagnostics = await connection.scalar(
            text("SELECT diagnostics::text FROM knowledge.retrieval_records")
        )
    assert diagnostics is not None and '"dropped": 1' in diagnostics


async def test_contexts_require_document_and_version(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _published(stack, principal, key="context")
    task = await _ingest(stack, principal, document, key="context")
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")
    async with stack.services.retrieval._uow(CALLER_A) as session:
        hits = await session.search.search(CALLER_A, _query(kb_id))
    assert hits
    async with stack.postgres.admin_engine.begin() as connection:
        await connection.execute(
            text("DELETE FROM knowledge.chunks WHERE version_id = :version_id"),
            {"version_id": hits[0].chunk.version_id},
        )
        await connection.execute(
            text("DELETE FROM knowledge.document_versions WHERE version_id = :version_id"),
            {"version_id": hits[0].chunk.version_id},
        )
    async with stack.services.retrieval._uow(CALLER_A) as session:
        with pytest.raises(DocumentNotFound):
            await stack.services.retrieval._contexts(session, CALLER_A, [_group(kb_id, hits)])


def _group(kb_id: UUID, hits: Any) -> RetrievalGroup:
    return RetrievalGroup(kb_id, 1, ScoreKind.TS_RANK_CD, hits)


def _query(kb_id: UUID) -> RetrievalQuery:
    return RetrievalQuery(
        kb_id=kb_id,
        index_revision=1,
        acl=AclVisibility.narrow(AclRef(), user=None, agent=None, session=None),
        query=NEEDLE,
        top_k=10,
        score_threshold=0.0,
        retrieval_mode=RetrievalMode.FULLTEXT,
        statement_timeout_ms=1000,
    )


def _request(kb_ids: list[UUID], **changes: Any) -> RetrievalRequest:
    fields: dict[str, Any] = {
        "kb_ids": tuple(kb_ids),
        "query": NEEDLE,
        "user": None,
        "agent": None,
        "session": None,
        "top_k": 10,
        "retrieval_mode": "fulltext",
        "score_threshold": 0.0,
        "index_revision": None,
        "rerank": False,
    }
    return RetrievalRequest(**{**fields, **changes})


def test_canceled_by_timeout_walks_the_cause_chain() -> None:
    class _SqlState(Exception):
        sqlstate = "57014"

    class _Other(Exception):
        sqlstate = "23505"

    assert canceled_by_timeout(_SqlState("cancel")) is True
    assert canceled_by_timeout(_Other("unique")) is False
    assert canceled_by_timeout(RuntimeError("plain")) is False
    wrapped = RuntimeError("wrapper")
    wrapped.__cause__ = asyncpg.QueryCanceledError("canceling statement due to statement timeout")
    assert canceled_by_timeout(wrapped) is True
    deep: BaseException = RuntimeError("deep")
    for _ in range(CHAIN_DEPTH):
        nested = RuntimeError("nested")
        nested.__cause__ = deep
        deep = nested
    assert canceled_by_timeout(deep) is False
    assert active_document().title == "替身文档"


def test_required_helpers_fail_closed_on_inconsistent_state() -> None:
    revision = 3
    assert required_index_revision(revision) == revision
    with pytest.raises(KnowledgeUnavailable):
        required_index_revision(None)
    with pytest.raises(KnowledgeUnavailable):
        required_cleanup_task(None)
