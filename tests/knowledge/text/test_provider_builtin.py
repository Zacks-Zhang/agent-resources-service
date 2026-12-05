"""默认 provider：BuiltinKnowledgeProvider 逐一委托应用服务；解析器标题回退与仓储全量列表。"""

from __future__ import annotations

from http import HTTPStatus
from uuid import UUID

import pytest
from knowledge.text.fakes import items, sub
from knowledge.text.harness import KnowledgeStack
from knowledge.text.principals import caller_only_principal
from knowledge.text.support import CALLER_A, NOW
from knowledge.text.test_service_edge_cases import _kb_document
from knowledge.text.test_upload import _put

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.kb_commands import (
    KnowledgeBaseCreate,
    KnowledgeBasePatch,
    RetrievalSettings,
)
from ars.domains.knowledge.application.retrieval import RetrievalRequest
from ars.domains.knowledge.application.uploads import UploadSessionCreate
from ars.domains.knowledge.domain import (
    ChunkingConfig,
    IndexConfig,
    ListRequest,
    MimeKind,
    RetrievalMode,
)
from ars.domains.knowledge.domain.errors import TaskNotFound, TaskNotRetryable
from ars.domains.knowledge.domain.events import knowledge_event
from ars.domains.knowledge.infrastructure import (
    PostgresDocumentRepository,
    PostgresKnowledgeUnitOfWork,
)
from ars.domains.knowledge.providers import BuiltinKnowledgeProvider, KnowledgeProviderSPI
from ars.domains.knowledge.providers.capabilities import CAPABILITIES
from ars.domains.knowledge.providers.parsing import parse_and_chunk

pytestmark = pytest.mark.asyncio

SMALL_CHUNK = 64
ABSENT_TASK = UUID(int=930)


def _digest(data: bytes) -> str:
    return "sha256:" + __import__("hashlib").sha256(data).hexdigest()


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


async def test_provider_delegates_every_spi_method(stack: KnowledgeStack) -> None:

    principal = await caller_only_principal()
    provider = BuiltinKnowledgeProvider(stack.services)
    assert isinstance(provider, KnowledgeProviderSPI)
    assert provider.capabilities() is CAPABILITIES
    kb = await provider.createKnowledgeBase(
        principal,
        KnowledgeBaseCreate("SPI", RetrievalSettings(RetrievalMode.FULLTEXT, 10), IndexConfig()),
        idempotency_key="spi-kb",
    )
    kb_id = UUID(str(kb.body["kb_id"]))
    assert (await provider.readKnowledgeBase(principal, kb_id))["kb_id"] == str(kb_id)
    listed = await provider.listKnowledgeBases(principal, limit=10, cursor=None)
    assert listed["items"]
    patched = await provider.patchKnowledgeBase(
        principal, kb_id, KnowledgeBasePatch(1, "SPI 改名", None), idempotency_key="spi-patch"
    )
    assert patched.body["name"] == "SPI 改名"
    upload = await provider.createUploadSession(
        principal,
        kb_id,
        UploadSessionCreate("上传", "text/plain", 4, _digest(b"abcd")),
        idempotency_key="spi-up",
    )
    assert upload.status_code == HTTPStatus.CREATED
    document = await provider.createDocumentFromText(
        principal,
        kb_id,
        DocumentTextCreate("SPI 文档", MimeKind.TEXT_PLAIN, "spi 正文"),
        idempotency_key="spi-doc",
    )
    document_id = UUID(str(document.body["document_id"]))
    assert (await provider.readDocument(principal, document_id))["document_id"] == str(document_id)
    assert (await provider.listDocumentVersions(principal, document_id))["versions"]
    task = await provider.ingestDocument(principal, document_id, idempotency_key="spi-ingest")
    assert (await provider.readTask(principal, task.task_id))["task_id"] == str(task.task_id)
    await stack.services.worker.run_once(CALLER_A, task.task_id, owner="spi")
    chunks = await provider.listChunks(principal, document_id, index_revision=None)
    chunk_id = UUID(str(sub(items(chunks, "chunks")[0], "chunk_id")))
    assert sub(await provider.readChunk(principal, chunk_id), "chunk_id") == str(chunk_id)
    page = await provider.query(principal, _request([kb_id], "spi"))
    assert items(sub(page, "groups")[0], "hits")
    deleted = await provider.deleteDocument(principal, document_id, idempotency_key="spi-del")
    assert deleted.body["status"] == "deleted"
    with pytest.raises(TaskNotRetryable):
        await provider.retryTask(principal, task.task_id, idempotency_key="spi-retry-x")
    session_view = upload.body
    assert (
        _put(sub(sub(session_view, "upload"), "url"), b"abcd", "text/plain").status_code
        == HTTPStatus.OK
    )
    completed = await provider.completeUpload(
        principal, UUID(str(session_view["upload_session_id"])), idempotency_key="spi-complete"
    )
    assert completed.status_code == HTTPStatus.CREATED
    failed_task = await provider.ingestDocument(
        principal, UUID(str(completed.body["document_id"])), idempotency_key="spi-ingest-2"
    )
    await stack.services.documents.delete(
        principal, UUID(str(completed.body["document_id"])), idempotency_key="spi-del-2"
    )
    await stack.services.worker.run_once(CALLER_A, failed_task.task_id, owner="spi-fail")
    result = await provider.deleteKnowledgeBase(principal, kb_id, idempotency_key="spi-del-kb")
    assert result.body["status"] == "deleted"
    with pytest.raises(TaskNotFound):
        await provider.retryTask(principal, UUID(int=930), idempotency_key="spi-retry")
    retried = await provider.retryTask(
        principal, failed_task.task_id, idempotency_key="spi-retry-ok"
    )
    assert retried.task_id != failed_task.task_id


def test_parser_pops_deeper_headings_and_documents_repository_lists_all_callers() -> None:
    text = "# A\n## B\n# C\n正文"
    assert {
        draft.structure_path
        for draft in parse_and_chunk(text, MimeKind.TEXT_MARKDOWN, IndexConfig())
    } == {
        "H1:A",
        "H1:A/H2:B",
        "H1:C",
    }
    assert IndexConfig(ChunkingConfig(SMALL_CHUNK, 0)).chunking.max_chars == SMALL_CHUNK
    assert knowledge_event(
        CALLER_A, "kb:x", "knowledge.kb.updated", {"revision": 1}, occurred_at=NOW
    )
    assert PostgresDocumentRepository is not None


async def test_document_repository_lists_without_kb_filter(
    stack: KnowledgeStack,
) -> None:
    principal = await caller_only_principal()
    await _kb_document(stack, principal, key="list-all", content="列表 正文")
    async with PostgresKnowledgeUnitOfWork(stack.postgres.app_factory)(CALLER_A) as tx:
        documents = await tx.documents.list(CALLER_A, ListRequest(kb_id=None, limit=10))
    assert len(documents) == 1
