"""builtin-knowledge：把 KnowledgeProviderSPI v1 委托给应用服务；解析/切分见 parsing.py。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING
from uuid import UUID

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.knowledge_bases import (
    KnowledgeBaseCreate,
    KnowledgeBasePatch,
)
from ars.domains.knowledge.application.retrieval import RetrievalRequest
from ars.domains.knowledge.application.services import KnowledgeServices
from ars.domains.knowledge.application.unit_of_work import AcceptedTask, CommandResult
from ars.domains.knowledge.application.uploads import UploadSessionCreate
from ars.domains.knowledge.providers.capabilities import CAPABILITIES, ProviderCapabilities

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = ["BuiltinKnowledgeProvider", "CAPABILITIES"]


class BuiltinKnowledgeProvider:
    """默认 provider：不支持的能力由应用服务按 CAPABILITIES 显式拒绝，不做隐式降级。"""

    def __init__(self, services: KnowledgeServices) -> None:
        self._services = services

    async def createKnowledgeBase(
        self,
        principal: KnowledgePrincipal,
        command: KnowledgeBaseCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        return await self._services.bases.create(
            principal, command, idempotency_key=idempotency_key
        )

    async def readKnowledgeBase(
        self, principal: KnowledgePrincipal, kb_id: UUID
    ) -> Mapping[str, object]:
        return await self._services.bases.get(principal, kb_id)

    async def listKnowledgeBases(
        self, principal: KnowledgePrincipal, *, limit: int, cursor: str | None
    ) -> Mapping[str, object]:
        return await self._services.bases.list(principal, limit=limit, cursor=cursor)

    async def patchKnowledgeBase(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: KnowledgeBasePatch,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        return await self._services.bases.patch(
            principal, kb_id, command, idempotency_key=idempotency_key
        )

    async def deleteKnowledgeBase(
        self, principal: KnowledgePrincipal, kb_id: UUID, *, idempotency_key: str
    ) -> CommandResult:
        return await self._services.bases.delete(principal, kb_id, idempotency_key=idempotency_key)

    async def createDocumentFromText(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: DocumentTextCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        return await self._services.documents.create_from_text(
            principal, kb_id, command, idempotency_key=idempotency_key
        )

    async def createUploadSession(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: UploadSessionCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        return await self._services.uploads.create_session(
            principal, kb_id, command, idempotency_key=idempotency_key
        )

    async def completeUpload(
        self, principal: KnowledgePrincipal, session_id: UUID, *, idempotency_key: str
    ) -> CommandResult:
        return await self._services.uploads.complete(
            principal, session_id, idempotency_key=idempotency_key
        )

    async def readDocument(
        self, principal: KnowledgePrincipal, document_id: UUID
    ) -> Mapping[str, object]:
        return await self._services.queries.get(principal, document_id)

    async def deleteDocument(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> CommandResult:
        return await self._services.documents.delete(
            principal, document_id, idempotency_key=idempotency_key
        )

    async def listDocumentVersions(
        self, principal: KnowledgePrincipal, document_id: UUID
    ) -> Mapping[str, object]:
        return await self._services.queries.versions(principal, document_id)

    async def ingestDocument(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask:
        return await self._services.documents.ingest(
            principal, document_id, idempotency_key=idempotency_key
        )

    async def listChunks(
        self,
        principal: KnowledgePrincipal,
        document_id: UUID,
        *,
        index_revision: int | None,
    ) -> Mapping[str, object]:
        return await self._services.queries.list_chunks(
            principal, document_id, index_revision=index_revision
        )

    async def readChunk(
        self, principal: KnowledgePrincipal, chunk_id: UUID
    ) -> Mapping[str, object]:
        return await self._services.queries.get_chunk(principal, chunk_id)

    async def readTask(self, principal: KnowledgePrincipal, task_id: UUID) -> Mapping[str, object]:
        return await self._services.tasks.get(principal, task_id)

    async def retryTask(
        self, principal: KnowledgePrincipal, task_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask:
        return await self._services.tasks.retry(principal, task_id, idempotency_key=idempotency_key)

    async def query(
        self, principal: KnowledgePrincipal, request: RetrievalRequest
    ) -> Mapping[str, object]:
        return await self._services.retrieval.query(principal, request)

    def capabilities(self) -> ProviderCapabilities:
        return CAPABILITIES
