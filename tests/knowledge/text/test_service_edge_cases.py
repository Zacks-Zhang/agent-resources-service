"""服务层边界：缺失版本/知识库/文档的防御分支、不可解析文档、发布缺失 revision 与 SPI 委托。"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import replace
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from knowledge.text.fakes import (
    FailingStore,
    active_document,
    unavailable,
)
from knowledge.text.harness import KnowledgeStack
from knowledge.text.principals import caller_only_principal
from knowledge.text.support import CALLER_A, NOW
from knowledge.text.test_service_documents import StubRepository, StubSession, StubUnitOfWork
from sqlalchemy import text

from ars.domains.knowledge.application.document_reads import DocumentQueries
from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.ingestion import KnowledgeWorker
from ars.domains.knowledge.application.kb_commands import (
    KnowledgeBaseCreate,
    RetrievalSettings,
)
from ars.domains.knowledge.domain import (
    AclRef,
    CleanupStatus,
    DocumentVersion,
    IndexConfig,
    KnowledgeBase,
    KnowledgeBaseStatus,
    MimeKind,
    ParseStatus,
    RetrievalMode,
    TaskStatus,
)
from ars.domains.knowledge.domain.errors import (
    DocumentNotFound,
    IndexNotReady,
    IndexRevisionNotFound,
    KnowledgeBaseNotActive,
    KnowledgeBaseNotFound,
)
from ars.domains.knowledge.infrastructure import (
    PostgresKnowledgeUnitOfWork,
)

pytestmark = pytest.mark.asyncio

DIGEST = "sha256:" + "b" * 64
UNPARSEABLE = " \n\n "
CURSOR_KEY = b"0123456789abcdef0123456789abcdef"
SMALL_CHUNK = 64
MULTI_CHUNK_TEXT = "needle alpha beta gamma " * 2 + "\n\n" + "needle delta epsilon zeta " * 2
CLEANUP_TASKS = 2
EXPECTED_HITS = 2


async def _kb_document(
    stack: KnowledgeStack, principal: Any, *, key: str, content: str
) -> tuple[UUID, Any]:
    kb = (
        await stack.services.bases.create(
            principal,
            KnowledgeBaseCreate(
                f"边界 {key}", RetrievalSettings(RetrievalMode.FULLTEXT, 10), IndexConfig()
            ),
            idempotency_key=f"kb-{key}",
        )
    ).body
    kb_id = UUID(str(kb["kb_id"]))
    document = await stack.services.documents.create_from_text(
        principal,
        kb_id,
        DocumentTextCreate(key, MimeKind.TEXT_PLAIN, content),
        idempotency_key=f"doc-{key}",
    )
    return kb_id, document.body


async def _sql(stack: KnowledgeStack, statement: str, **params: Any) -> None:
    async with stack.postgres.admin_engine.begin() as connection:
        await connection.execute(text(statement), params)


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _version(document_id: UUID, version_id: UUID) -> DocumentVersion:
    return DocumentVersion(
        caller=CALLER_A,
        kb_id=UUID(int=901),
        document_id=document_id,
        version_id=version_id,
        version=1,
        content_digest=DIGEST,
        mime_type=MimeKind.TEXT_PLAIN,
        byte_size=4,
        object_key="knowledge/t/c/k/d/v/abc",
        acl=AclRef(),
        parse_status=ParseStatus.PENDING,
        created_at=NOW,
    )


async def test_current_version_guards_with_inconsistent_rows(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    document = replace(active_document(), current_version=None)
    session = StubSession(
        bases=StubRepository(),
        documents=StubRepository({"get": document, "list_versions": []}),
        chunks=StubRepository(),
        idempotency=StubRepository({"lock": None, "get": None}),
    )
    queries = DocumentQueries(
        uow=StubUnitOfWork(session),
        clock=stack.clock,
        objects=FailingStore(),
        cursor_key=CURSOR_KEY,
    )
    with pytest.raises(DocumentNotFound):
        await queries.get(principal, UUID(int=902))
    stale = replace(
        active_document(),
        current_version=2,
    )
    session.documents.values["get"] = stale
    session.documents.values["list_versions"] = [_version(UUID(int=902), UUID(int=903))]
    with pytest.raises(DocumentNotFound):
        await queries.get(principal, UUID(int=902))


async def test_list_chunks_requires_a_published_revision(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    _, document = await _kb_document(stack, principal, key="unpublished", content="未发布 正文")
    document_id = UUID(str(document["document_id"]))
    with pytest.raises(IndexNotReady):
        await stack.services.queries.list_chunks(principal, document_id, index_revision=None)
    with pytest.raises(IndexRevisionNotFound):
        await stack.services.queries.list_chunks(principal, document_id, index_revision=42)


async def test_create_from_text_with_unknown_base_does_not_touch_storage(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    store = FailingStore()
    documents = type(stack.services.documents)(
        uow=stack.services.documents._uow,
        clock=stack.clock,
        objects=store,
        capabilities=stack.services.documents._capabilities,
        scheduler=cast(Any, stack.services),
    )
    with pytest.raises(KnowledgeBaseNotFound):
        await documents.create_from_text(
            principal,
            UUID(int=910),
            DocumentTextCreate("x", MimeKind.TEXT_PLAIN, "x"),
            idempotency_key="doc-x",
        )
    assert store.deleted_keys == []


async def test_delete_guards_for_missing_rows_and_inactive_base(
    stack: KnowledgeStack, caplog: pytest.LogCaptureFixture
) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _kb_document(stack, principal, key="delete", content="删除 正文")
    document_id = UUID(str(document["document_id"]))
    session = StubSession(
        bases=StubRepository({"get_for_update": None}),
        documents=StubRepository({"get": active_document(kb_id)}),
        chunks=StubRepository(),
        idempotency=StubRepository({"lock": None, "get": None}),
    )
    documents = type(stack.services.documents)(
        uow=StubUnitOfWork(session),
        clock=stack.clock,
        objects=FailingStore(),
        capabilities=stack.services.documents._capabilities,
        scheduler=cast(Any, stack.services),
    )
    with pytest.raises(KnowledgeBaseNotFound):
        await documents.delete(principal, document_id, idempotency_key="del-fake")
    session.bases.values["get_for_update"] = _knowledge_base(kb_id)
    session.documents.values["get_for_update"] = None
    with pytest.raises(DocumentNotFound):
        await documents.delete(principal, document_id, idempotency_key="del-fake-2")
    await _sql(
        stack,
        "UPDATE knowledge.knowledge_bases SET status = 'deleted', cleanup_status = 'pending', "
        "tombstoned_at = :now WHERE kb_id = :kb_id",
        now=NOW,
        kb_id=kb_id,
    )
    with pytest.raises(KnowledgeBaseNotActive):
        await stack.services.documents.delete(principal, document_id, idempotency_key="del-real")
    with caplog.at_level(logging.WARNING):
        await type(stack.services.documents)._discard(
            cast_documents(stack, FailingStore(delete_error=unavailable())), "knowledge/x"
        )
    assert "ObjectUnavailable" in caplog.text


def cast_documents(stack: KnowledgeStack, store: FailingStore) -> Any:
    return type(stack.services.documents)(
        uow=stack.services.documents._uow,
        clock=stack.clock,
        objects=store,
        capabilities=stack.services.documents._capabilities,
        scheduler=cast(Any, stack.services),
    )


def _knowledge_base(kb_id: UUID) -> KnowledgeBase:
    return KnowledgeBase(
        caller=CALLER_A,
        kb_id=kb_id,
        name="替身知识库",
        retrieval_mode=RetrievalMode.FULLTEXT,
        default_top_k=10,
        target_index_revision=1,
        published_index_revision=None,
        status=KnowledgeBaseStatus.ACTIVE,
        revision=1,
        cleanup_status=CleanupStatus.NOT_REQUIRED,
        created_at=NOW,
        updated_at=NOW,
    )


async def test_unparseable_document_fails_the_parse_stage(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    _, document = await _kb_document(stack, principal, key="unparseable", content=UNPARSEABLE)
    task = await stack.services.documents.ingest(
        principal, UUID(str(document["document_id"])), idempotency_key="ingest-u"
    )
    result = await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")
    assert result is not None and result.status is TaskStatus.FAILED
    assert result.error_code == "document_unparseable"


async def test_publish_fails_when_target_revision_row_is_missing(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _kb_document(stack, principal, key="publish", content="发布 正文")
    task = await stack.services.documents.ingest(
        principal, UUID(str(document["document_id"])), idempotency_key="ingest-p"
    )
    claimed = await _claimed(stack, task.task_id)
    await _sql(
        stack,
        "DELETE FROM knowledge.index_revisions WHERE kb_id = :kb_id AND index_revision = 1",
        kb_id=kb_id,
    )
    with pytest.raises(IndexRevisionNotFound):
        await stack.services.worker._publish(CALLER_A, claimed, "w")
    missing_base = KnowledgeWorker(
        uow=StubUnitOfWork(
            StubSession(
                StubRepository({"get_for_update": None}), StubRepository(), StubRepository()
            )
        ),
        clock=stack.clock,
        objects=FailingStore(),
    )
    with pytest.raises(KnowledgeBaseNotFound):
        await missing_base._publish(CALLER_A, claimed, "w")


async def _claimed(stack: KnowledgeStack, task_id: UUID) -> Any:
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        claimed = await tx.tasks.claim(CALLER_A, task_id, owner="w", now=NOW)
    assert claimed is not None
    return claimed


async def _task(stack: KnowledgeStack, task_id: UUID) -> Any:
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        task = await tx.tasks.get(CALLER_A, task_id)
    assert task is not None
    return task


async def test_deleting_an_already_deleted_base_returns_its_view(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, _ = await _kb_document(stack, principal, key="twice", content="二次 正文")
    await stack.services.bases.delete(principal, kb_id, idempotency_key="del-1")
    again = await stack.services.bases.delete(principal, kb_id, idempotency_key="del-2")
    assert again.status_code == HTTPStatus.OK and again.body["status"] == "deleted"
    assert again.replayed is False
