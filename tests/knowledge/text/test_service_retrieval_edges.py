"""服务层边界（二）：检索二次校验/上下文、清理跳过已删文档、幂等执行、上传加锁分支与 SPI 委托。"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from knowledge.text.fakes import (
    FailingStore,
    items,
    stored_response,
    sub,
)
from knowledge.text.harness import KnowledgeStack
from knowledge.text.principals import caller_only_principal
from knowledge.text.support import CALLER_A, NOW
from knowledge.text.test_service_documents import StubRepository, StubSession, StubUnitOfWork
from sqlalchemy import text

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.kb_commands import (
    KnowledgeBaseCreate,
    RetrievalSettings,
)
from ars.domains.knowledge.application.retrieval import RetrievalRequest
from ars.domains.knowledge.application.tasks import task_event
from ars.domains.knowledge.application.unit_of_work import (
    CommandResult,
    IdempotentCommand,
    execute_idempotent,
)
from ars.domains.knowledge.application.uploads import UploadService, UploadSessionCreate
from ars.domains.knowledge.domain import (
    AclRef,
    AclVisibility,
    ChunkingConfig,
    DocumentVersion,
    IndexConfig,
    MimeKind,
    ParseStatus,
    RetrievalGroup,
    RetrievalMode,
    RetrievalQuery,
    ScoreKind,
    UploadSession,
    UploadStatus,
)
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    DocumentNotFound,
    IndexNotReady,
    UploadSessionNotFound,
)
from ars.domains.knowledge.domain.ports import StoredObject
from ars.domains.knowledge.infrastructure import (
    PostgresKnowledgeUnitOfWork,
)
from ars.domains.knowledge.providers.capabilities import CAPABILITIES

pytestmark = pytest.mark.asyncio

DIGEST = "sha256:" + "b" * 64
CURSOR_KEY = b"0123456789abcdef0123456789abcdef"
SMALL_CHUNK = 64
MULTI_CHUNK_TEXT = "needle alpha beta gamma " * 2 + "\n\n" + "needle delta epsilon zeta " * 2
CLEANUP_TASKS = 2
EXPECTED_HITS = 2
ABSENT_TASK = UUID(int=930)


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


async def _task(stack: KnowledgeStack, task_id: UUID) -> Any:
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        task = await tx.tasks.get(CALLER_A, task_id)
    assert task is not None
    return task


async def test_retrieval_requires_published_revision_and_dedupes_contexts(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    small = await stack.services.bases.create(
        principal,
        KnowledgeBaseCreate(
            "多片段",
            RetrievalSettings(RetrievalMode.FULLTEXT, 10),
            IndexConfig(ChunkingConfig(SMALL_CHUNK, 0)),
        ),
        idempotency_key="kb-multi",
    )
    kb_id = UUID(str(small.body["kb_id"]))
    created = await stack.services.documents.create_from_text(
        principal,
        kb_id,
        DocumentTextCreate("multi", MimeKind.TEXT_PLAIN, MULTI_CHUNK_TEXT),
        idempotency_key="doc-multi",
    )
    document = created.body
    task = await stack.services.documents.ingest(
        principal, UUID(str(document["document_id"])), idempotency_key="ingest-m"
    )
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="w")
    request = _request([kb_id], "needle")
    page = await stack.services.retrieval.query(principal, request)
    assert len(items(sub(page, "groups")[0], "hits")) == EXPECTED_HITS
    titles = {sub(sub(hit, "document"), "title") for hit in items(sub(page, "groups")[0], "hits")}
    assert titles == {"multi"}
    await _sql(
        stack,
        "UPDATE knowledge.knowledge_bases SET published_index_revision = NULL WHERE kb_id = :kb_id",
        kb_id=kb_id,
    )
    with pytest.raises(IndexNotReady):
        await stack.services.retrieval.query(principal, request)
    async with stack.services.retrieval._uow(CALLER_A) as real:
        found = await real.search.search(CALLER_A, _query(kb_id))
    assert len(found) == EXPECTED_HITS
    missing = StubSession(
        bases=StubRepository(),
        documents=StubRepository(
            {"get": None, "get_version": _version(UUID(int=940), found[0].chunk.version_id)}
        ),
        chunks=StubRepository(),
    )
    async with StubUnitOfWork(missing)(CALLER_A) as session:
        with pytest.raises(DocumentNotFound):
            await stack.services.retrieval._contexts(
                session, CALLER_A, [RetrievalGroup(kb_id, 1, ScoreKind.TS_RANK_CD, found)]
            )


def _request(kb_ids: list[UUID], query: str) -> RetrievalRequest:
    return RetrievalRequest(
        kb_ids=tuple(kb_ids),
        query=query,
        user=None,
        agent=None,
        session=None,
        top_k=10,
        retrieval_mode="fulltext",
        score_threshold=0.0,
        index_revision=None,
        rerank=False,
    )


def _query(kb_id: UUID) -> RetrievalQuery:
    return RetrievalQuery(
        kb_id=kb_id,
        index_revision=1,
        acl=AclVisibility.narrow(AclRef(), user=None, agent=None, session=None),
        query="needle",
        top_k=10,
        score_threshold=0.0,
        retrieval_mode=RetrievalMode.FULLTEXT,
        statement_timeout_ms=1000,
    )


async def test_cleanup_of_base_skips_already_deleted_documents(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id, document = await _kb_document(stack, principal, key="skip", content="跳过 正文")
    document_id = UUID(str(document["document_id"]))
    await stack.services.documents.delete(principal, document_id, idempotency_key="del-doc")
    before = await _document_revision(stack, document_id)
    await stack.services.bases.delete(principal, kb_id, idempotency_key="del-kb")
    assert await _document_revision(stack, document_id) == before
    rows = await _rows(
        stack, "SELECT task_id, document_ids FROM knowledge.knowledge_tasks WHERE kind = 'cleanup'"
    )
    assert len(rows) == CLEANUP_TASKS
    event = task_event(
        CALLER_A,
        await _task(stack, UUID(str(rows[0][0]))),
        NOW,
        extra={"extra": 1},
    )
    assert event.payload["extra"] == 1


async def _document_revision(stack: KnowledgeStack, document_id: UUID) -> Any:
    rows = await _rows(
        stack, "SELECT revision FROM knowledge.documents WHERE document_id = :d", d=document_id
    )
    return rows[0][0]


async def _rows(stack: KnowledgeStack, statement: str, **params: Any) -> list[Any]:
    async with stack.postgres.admin_engine.connect() as connection:
        return [tuple(row) for row in await connection.execute(text(statement), params)]


async def test_execute_idempotent_runs_the_action_for_a_new_key(stack: KnowledgeStack) -> None:
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        command = IdempotentCommand("edge", "new-key", {"a": 1}, DIGEST)
        result = await execute_idempotent(tx, CALLER_A, command, _ok)
        assert result.replayed is False
        replay = await execute_idempotent(tx, CALLER_A, command, _ok)
        assert replay.replayed is True
        await tx.idempotency.put(CALLER_A, stored_response("edge"))


async def _ok() -> CommandResult:
    return CommandResult(200, {"ok": True}, False)


async def test_upload_guards_for_locked_session_and_unsupported_capabilities(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    kb_id, _ = await _kb_document(stack, principal, key="upload", content="上传 正文")
    command = UploadSessionCreate("上传", "text/plain", 4, DIGEST)
    limited = UploadService(
        uow=stack.services.uploads._uow,
        clock=stack.clock,
        objects=FailingStore(),
        url_ttl_seconds=600,
        capabilities=replace(CAPABILITIES, supported_mime_types=()),
    )
    with pytest.raises(CapabilityUnsupported):
        await limited.create_session(principal, kb_id, command, idempotency_key="up-limited")
    session = UploadSession(
        caller=CALLER_A,
        kb_id=kb_id,
        document_id=UUID(int=920),
        version_id=UUID(int=921),
        upload_session_id=UUID(int=922),
        title="上传",
        mime_type=MimeKind.TEXT_PLAIN,
        declared_byte_size=4,
        declared_digest=_digest(b"abcd"),
        object_key="knowledge/t/c/k/d/v/abc",
        status=UploadStatus.OPEN,
        expires_at=NOW + timedelta(minutes=15),
        created_at=NOW,
    )
    inner = stack.services.uploads._uow
    missing_lock = _MissingLockUnitOfWork(inner, session)

    class _Store:
        async def get(self, *, key: str, max_bytes: int) -> StoredObject:
            del key, max_bytes
            return StoredObject(data=b"abcd", content_type="text/plain")

    uploads = UploadService(
        uow=cast(Any, missing_lock),
        clock=stack.clock,
        objects=cast(Any, _Store()),
        url_ttl_seconds=600,
    )
    with pytest.raises(UploadSessionNotFound):
        await uploads.complete(principal, UUID(int=922), idempotency_key="complete-locked")


class _MissingLockUnitOfWork:
    """真实事务，但 uploads.get_for_update 返回 None：模拟会话在加锁前被删除。"""

    def __init__(self, inner: Any, session: Any) -> None:
        self._inner = inner
        self._session = session

    def __call__(self, scope: Any) -> Any:
        context = self._inner(scope)
        session = self._session

        class _Uploads:
            def __init__(self, real: Any, locked: Any) -> None:
                self._real = real
                self._session = locked

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

            async def get(self, *args: Any, **kwargs: Any) -> Any:
                del args, kwargs
                return self._session

            async def get_for_update(self, *args: Any, **kwargs: Any) -> None:
                del args, kwargs

        class _Session:
            def __init__(self, real: Any) -> None:
                self._real = real
                self.uploads = _Uploads(real.uploads, session)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        class _Context:
            async def __aenter__(self) -> Any:
                return _Session(await context.__aenter__())

            async def __aexit__(self, *exc: Any) -> Any:
                return await context.__aexit__(*exc)

        return _Context()
