"""KnowledgeProviderSPI v1：默认与外部 provider 共同实现的类型化协议（方法名按 SPI 冻结）。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Protocol, runtime_checkable
from uuid import UUID

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.knowledge_bases import (
    KnowledgeBaseCreate,
    KnowledgeBasePatch,
)
from ars.domains.knowledge.application.retrieval import RetrievalRequest
from ars.domains.knowledge.application.unit_of_work import AcceptedTask, CommandResult
from ars.domains.knowledge.application.uploads import UploadSessionCreate
from ars.domains.knowledge.providers.capabilities import ProviderCapabilities

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = ["KnowledgeProviderSPI", "ProviderCapabilities"]


@runtime_checkable
class KnowledgeProviderSPI(Protocol):
    """SPI 与 KnowledgeServices 同形：所有方法以 KnowledgePrincipal 为首参，视图为线上 JSON。"""

    async def createKnowledgeBase(
        self,
        principal: KnowledgePrincipal,
        command: KnowledgeBaseCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult: ...

    async def readKnowledgeBase(
        self, principal: KnowledgePrincipal, kb_id: UUID
    ) -> Mapping[str, object]: ...

    async def listKnowledgeBases(
        self, principal: KnowledgePrincipal, *, limit: int, cursor: str | None
    ) -> Mapping[str, object]: ...

    async def patchKnowledgeBase(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: KnowledgeBasePatch,
        *,
        idempotency_key: str,
    ) -> CommandResult: ...

    async def deleteKnowledgeBase(
        self, principal: KnowledgePrincipal, kb_id: UUID, *, idempotency_key: str
    ) -> CommandResult: ...

    async def createDocumentFromText(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: DocumentTextCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult: ...

    async def createUploadSession(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: UploadSessionCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult: ...

    async def completeUpload(
        self, principal: KnowledgePrincipal, session_id: UUID, *, idempotency_key: str
    ) -> CommandResult: ...

    async def readDocument(
        self, principal: KnowledgePrincipal, document_id: UUID
    ) -> Mapping[str, object]: ...

    async def deleteDocument(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> CommandResult: ...

    async def listDocumentVersions(
        self, principal: KnowledgePrincipal, document_id: UUID
    ) -> Mapping[str, object]: ...

    async def ingestDocument(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask: ...

    async def listChunks(
        self,
        principal: KnowledgePrincipal,
        document_id: UUID,
        *,
        index_revision: int | None,
    ) -> Mapping[str, object]: ...

    async def readChunk(
        self, principal: KnowledgePrincipal, chunk_id: UUID
    ) -> Mapping[str, object]: ...

    async def readTask(
        self, principal: KnowledgePrincipal, task_id: UUID
    ) -> Mapping[str, object]: ...

    async def retryTask(
        self, principal: KnowledgePrincipal, task_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask: ...

    async def query(
        self, principal: KnowledgePrincipal, request: RetrievalRequest
    ) -> Mapping[str, object]: ...

    def capabilities(self) -> ProviderCapabilities: ...
