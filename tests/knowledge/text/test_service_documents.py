"""服务层直调（主线程）：文档创建/删除/入队的幂等与失败分支，以及文档读取用例的全部查询路径。"""

from __future__ import annotations

from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from knowledge.text.fakes import FailingStore, active_document, items, sub, unavailable
from knowledge.text.harness import KnowledgeStack, object_store
from knowledge.text.principals import actor_principal, caller_only_principal
from knowledge.text.support import CALLER_A, NOW, make_identity, query_rows
from sqlalchemy import text

from ars.domains.knowledge.application.document_reads import DocumentQueries
from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.kb_commands import KnowledgeBaseCreate, RetrievalSettings
from ars.domains.knowledge.domain import (
    AclRef,
    Chunk,
    DocumentVersion,
    IndexConfig,
    MimeKind,
    ParseStatus,
    RetrievalMode,
)
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    ChunkNotFound,
    DocumentNotActive,
    DocumentNotFound,
    InvalidRequest,
    KnowledgeBaseNotActive,
    KnowledgeBaseNotFound,
    ObjectTooLarge,
    ObjectUnavailable,
    TaskNotFound,
)
from ars.domains.knowledge.providers.capabilities import MAX_DOCUMENT_CHARS

pytestmark = pytest.mark.asyncio

DIGEST = "sha256:" + "f" * 64
TEXT = "服务层 正文"


@dataclass
class StubRepository:
    values: dict[str, Any] = field(default_factory=dict)

    def __getattr__(self, name: str) -> Any:
        if name not in self.values:
            raise AttributeError(name)
        outcome = self.values[name]

        async def call(*args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        return call


@dataclass
class StubSession:
    bases: Any
    documents: Any
    chunks: Any
    idempotency: Any = None


class StubUnitOfWork:
    def __init__(self, session: StubSession) -> None:
        self.session = session

    def __call__(self, scope: Any) -> Any:
        session = self.session

        @dataclass
        class _Context:
            async def __aenter__(self) -> StubSession:
                return session

            async def __aexit__(self, *exc: Any) -> None:
                return None

        return _Context()


async def _create_kb(stack: KnowledgeStack, principal: Any) -> Any:
    return (
        await stack.services.bases.create(
            principal,
            KnowledgeBaseCreate(
                "服务层知识库", RetrievalSettings(RetrievalMode.FULLTEXT, 10), IndexConfig()
            ),
            idempotency_key="kb-1",
        )
    ).body["kb_id"]


async def _create_document(stack: KnowledgeStack, principal: Any, kb_id: UUID, *, key: str) -> Any:
    result = await stack.services.documents.create_from_text(
        principal,
        kb_id,
        DocumentTextCreate("服务层文档", MimeKind.TEXT_PLAIN, TEXT),
        idempotency_key=key,
    )
    assert result.status_code == HTTPStatus.CREATED
    return result


async def test_create_from_text_is_idempotent_and_rejects_oversized_content(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    kb_id = UUID(str(await _create_kb(stack, principal)))
    first = await _create_document(stack, principal, kb_id, key="doc-1")
    replay = await _create_document(stack, principal, kb_id, key="doc-1")
    assert replay.replayed is True and replay.body == first.body
    assert first.replayed is False
    with pytest.raises(InvalidRequest, match="document limit"):
        await stack.services.documents.create_from_text(
            principal,
            kb_id,
            DocumentTextCreate("超限", MimeKind.TEXT_PLAIN, "x" * (MAX_DOCUMENT_CHARS + 1)),
            idempotency_key="doc-big",
        )
    rows = await query_rows(stack.postgres, "SELECT count(*) FROM knowledge.documents")
    assert rows == [(1,)]


async def test_create_from_text_discards_object_when_storage_fails(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = UUID(str(await _create_kb(stack, principal)))
    failing = FailingStore(put_error=unavailable())
    documents = type(stack.services.documents)(
        uow=stack.services.documents._uow,
        clock=stack.clock,
        objects=failing,
        capabilities=stack.services.documents._capabilities,
        scheduler=cast(Any, stack.services),
    )
    with pytest.raises(ObjectUnavailable):
        await documents.create_from_text(
            principal,
            kb_id,
            DocumentTextCreate("失败", MimeKind.TEXT_PLAIN, TEXT),
            idempotency_key="doc-fail",
        )
    assert len(failing.deleted_keys) == 1
    assert await query_rows(stack.postgres, "SELECT count(*) FROM knowledge.documents") == [(0,)]


async def test_delete_replay_not_found_and_already_deleted(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = UUID(str(await _create_kb(stack, principal)))
    document = (await _create_document(stack, principal, kb_id, key="doc-1")).body
    document_id = UUID(str(document["document_id"]))
    first = await stack.services.documents.delete(principal, document_id, idempotency_key="del-1")
    replay = await stack.services.documents.delete(principal, document_id, idempotency_key="del-1")
    assert replay.replayed is True and replay.body == first.body
    again = await stack.services.documents.delete(principal, document_id, idempotency_key="del-2")
    assert again.status_code == HTTPStatus.OK and again.body["status"] == "deleted"
    assert await query_rows(
        stack.postgres, "SELECT count(*) FROM knowledge.knowledge_tasks WHERE kind = 'cleanup'"
    ) == [(1,)]
    with pytest.raises(DocumentNotFound):
        await stack.services.documents.delete(principal, UUID(int=1), idempotency_key="del-3")


async def test_ingest_replay_not_found_and_inactive_targets(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = UUID(str(await _create_kb(stack, principal)))
    document = (await _create_document(stack, principal, kb_id, key="doc-1")).body
    document_id = UUID(str(document["document_id"]))
    first = await stack.services.documents.ingest(
        principal, document_id, idempotency_key="ingest-1"
    )
    replay = await stack.services.documents.ingest(
        principal, document_id, idempotency_key="ingest-1"
    )
    assert replay.task_id == first.task_id and replay.result.replayed is True
    with pytest.raises(DocumentNotFound):
        await stack.services.documents.ingest(principal, UUID(int=2), idempotency_key="ingest-2")
    await stack.services.documents.delete(principal, document_id, idempotency_key="del-1")
    with pytest.raises(DocumentNotActive):
        await stack.services.documents.ingest(principal, document_id, idempotency_key="ingest-3")
    other = (await _create_document(stack, principal, kb_id, key="doc-2")).body
    async with stack.postgres.admin_engine.begin() as connection:
        await connection.execute(
            text(
                "UPDATE knowledge.knowledge_bases SET status = 'deleted', "
                "cleanup_status = 'pending', tombstoned_at = :now WHERE kb_id = :kb_id"
            ),
            {"now": NOW, "kb_id": kb_id},
        )
    with pytest.raises(KnowledgeBaseNotActive):
        await stack.services.documents.ingest(
            principal, UUID(str(other["document_id"])), idempotency_key="ingest-4"
        )


async def test_queries_read_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = UUID(str(await _create_kb(stack, principal)))
    first = (await _create_document(stack, principal, kb_id, key="doc-1")).body
    second = (await _create_document(stack, principal, kb_id, key="doc-2")).body
    queries = stack.services.queries
    page = await queries.list(principal, kb_id, limit=1)
    assert [item["document_id"] for item in items(page, "items")] == sorted(
        [first["document_id"], second["document_id"]]
    )[:1]
    assert sub(page, "next_cursor")
    following = await queries.list(principal, kb_id, limit=1, cursor=str(page["next_cursor"]))
    assert items(following, "items") and sub(following, "next_cursor") is None
    with pytest.raises(KnowledgeBaseNotFound):
        await queries.list(principal, UUID(int=3))
    document_id = UUID(str(first["document_id"]))
    assert sub(await queries.get(principal, document_id), "document_id") == first["document_id"]
    versions = await queries.versions(principal, document_id)
    assert [item["version"] for item in items(versions, "versions")] == [1]
    data, mime = await queries.download(principal, document_id, 1)
    assert data.decode() == TEXT and mime == "text/plain"
    task = await stack.services.documents.ingest(principal, document_id, idempotency_key="ingest-1")
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="worker-queries")
    chunks = await queries.list_chunks(principal, document_id, index_revision=None)
    assert sub(chunks, "index_revision") == 1 and len(items(chunks, "chunks")) == 1
    chunk_id = UUID(str(sub(items(chunks, "chunks")[0], "chunk_id")))
    assert sub(await queries.get_chunk(principal, chunk_id), "chunk_id") == str(chunk_id)
    with pytest.raises(CapabilityUnsupported):
        await queries.update_chunk(principal, chunk_id, idempotency_key="patch-1")


async def test_queries_hide_invisible_or_missing_versions(stack: KnowledgeStack) -> None:
    identity = make_identity()
    principal = await actor_principal(identity)
    kb_id = UUID(str(await _create_kb(stack, principal)))
    document = (await _create_document(stack, principal, kb_id, key="doc-actor")).body
    document_id = UUID(str(document["document_id"]))
    task = await stack.services.documents.ingest(
        principal, document_id, idempotency_key="ingest-actor"
    )
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="worker-actor")
    listed = await stack.services.queries.list_chunks(principal, document_id, index_revision=None)
    chunk_id = UUID(str(sub(items(listed, "chunks")[0], "chunk_id")))
    caller_only = await caller_only_principal()
    queries = stack.services.queries
    for call in (
        queries.get(caller_only, document_id),
        queries.versions(caller_only, document_id),
        queries.download(caller_only, document_id, 1),
        queries.list_chunks(caller_only, document_id, index_revision=None),
    ):
        with pytest.raises(DocumentNotFound):
            await call
    with pytest.raises(ChunkNotFound):
        await queries.get_chunk(caller_only, chunk_id)
    with pytest.raises(ChunkNotFound):
        await queries.get_chunk(principal, UUID(int=4))
    await stack.services.documents.delete(principal, document_id, idempotency_key="del-actor")
    with pytest.raises(ChunkNotFound):
        await queries.get_chunk(principal, chunk_id)


async def test_queries_with_missing_kb_version_or_oversized_object(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    version = DocumentVersion(
        caller=CALLER_A,
        kb_id=UUID(int=701),
        document_id=UUID(int=702),
        version_id=UUID(int=703),
        version=1,
        content_digest=DIGEST,
        mime_type=MimeKind.TEXT_PLAIN,
        byte_size=4,
        object_key="knowledge/t/c/k/d/v/abc",
        acl=AclRef(),
        parse_status=ParseStatus.PENDING,
        created_at=NOW,
    )
    session = StubSession(
        bases=StubRepository({"get": None}),
        documents=StubRepository(
            {"get": active_document(), "list_versions": [version], "get_version": None}
        ),
        chunks=StubRepository({"get": None}),
    )
    queries = DocumentQueries(
        uow=StubUnitOfWork(session),
        clock=stack.clock,
        objects=object_store(stack.postgres),
        cursor_key=b"0123456789abcdef0123456789abcdef",
    )
    with pytest.raises(KnowledgeBaseNotFound):
        await queries.list_chunks(principal, UUID(int=702), index_revision=None)
    with pytest.raises(ChunkNotFound):
        await queries.get_chunk(principal, UUID(int=705))
    session.chunks.values["get"] = _chunk(UUID(int=702), UUID(int=703))
    with pytest.raises(ChunkNotFound):
        await queries.get_chunk(principal, UUID(int=705))
    document = (
        await _create_document(
            stack, principal, UUID(str(await _create_kb(stack, principal))), key="doc-big"
        )
    ).body
    oversized = DocumentQueries(
        uow=stack.services.queries._uow,
        clock=stack.clock,
        objects=FailingStore(get_error=ObjectTooLarge("too big")),
        cursor_key=b"0123456789abcdef0123456789abcdef",
    )
    with pytest.raises(ObjectUnavailable, match="bounded read"):
        await oversized.download(principal, UUID(str(document["document_id"])), 1)
    with pytest.raises(TaskNotFound):
        await stack.services.tasks.get(principal, UUID(int=9))


def _chunk(document_id: UUID, version_id: UUID) -> Any:
    return Chunk(
        caller=CALLER_A,
        kb_id=UUID(int=701),
        document_id=document_id,
        version_id=version_id,
        index_revision=1,
        chunk_id=UUID(int=705),
        ordinal=0,
        content="chunk",
        structure_path="",
        start_offset=0,
        end_offset=5,
        token_count=1,
        chunk_digest=DIGEST,
        created_at=NOW,
    )
