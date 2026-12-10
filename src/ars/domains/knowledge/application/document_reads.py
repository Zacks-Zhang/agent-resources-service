"""文档查询：列表、读取、版本、下载、chunk 列表/查看；按 id 读取套用 actor 可见性。"""

from __future__ import annotations

from typing import TYPE_CHECKING, NoReturn
from uuid import UUID

from ars.domains.knowledge.application.access import (
    KNOWLEDGE_SCOPE,
    actor_visibility,
    require_scopes,
)
from ars.domains.knowledge.application.pagination import (
    DOCUMENTS_OPERATION,
    cursor_after,
    cursor_context,
    list_page,
)
from ars.domains.knowledge.application.unit_of_work import (
    KnowledgeSession,
    KnowledgeUnitOfWork,
)
from ars.domains.knowledge.application.views import (
    chunk_list_view,
    chunk_view,
    document_view,
    version_view,
)
from ars.domains.knowledge.domain.enums import DocumentStatus
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    ChunkNotFound,
    DocumentNotFound,
    IndexNotReady,
    IndexRevisionNotFound,
    KnowledgeBaseNotFound,
    ObjectTooLarge,
    ObjectUnavailable,
    VersionNotFound,
)
from ars.domains.knowledge.domain.models import Document, DocumentVersion
from ars.domains.knowledge.domain.ports import DEFAULT_PAGE_SIZE, Clock, ListRequest, ObjectStore
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.knowledge.providers.capabilities import MAX_UPLOAD_BYTES
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = ["DocumentQueries"]


async def active_document(tx: KnowledgeSession, scope: CallerScope, document_id: UUID) -> Document:
    """按 id 读取：不存在、已删除或跨 caller 不可区分。"""

    document = await tx.documents.get(scope, document_id)
    if document is None or document.status is not DocumentStatus.ACTIVE:
        raise DocumentNotFound()
    return document


async def current_version(
    tx: KnowledgeSession, scope: CallerScope, document: Document
) -> DocumentVersion:
    if document.current_version is None:
        raise DocumentNotFound()
    versions = await tx.documents.list_versions(scope, document.document_id)
    for version in versions:
        if version.version == document.current_version:
            return version
    raise DocumentNotFound()


class DocumentQueries:
    def __init__(
        self,
        *,
        uow: KnowledgeUnitOfWork,
        clock: Clock,
        objects: ObjectStore,
        cursor_key: bytes,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._objects = objects
        self._cursor_key = cursor_key

    async def list(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        *,
        limit: int = DEFAULT_PAGE_SIZE,
        cursor: str | None = None,
    ) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        scope = principal.caller
        now = self._clock.now()
        async with self._uow(scope) as tx:
            kb = await tx.bases.get(scope, kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
            context = cursor_context(
                principal,
                operation=DOCUMENTS_OPERATION,
                filters={"kb_id": str(kb_id)},
                view_digest=digest({"kb_id": str(kb_id), "kb_revision": kb.revision}),
            )
            after = cursor_after(self._cursor_key, cursor, context, now=now)
            rows = await tx.documents.list(
                scope, ListRequest(kb_id=kb_id, limit=limit + 1, after=after)
            )
        page = list_page(
            self._cursor_key,
            context,
            [(document.document_id, document_view(document)) for document in rows],
            limit=limit,
            now=now,
        )
        return {"kb_id": str(kb_id)} | page

    async def get(self, principal: KnowledgePrincipal, document_id: UUID) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        async with self._uow(principal.caller) as tx:
            document, _ = await self._visible(tx, principal, document_id)
            return document_view(document)

    async def versions(self, principal: KnowledgePrincipal, document_id: UUID) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        async with self._uow(principal.caller) as tx:
            document, _ = await self._visible(tx, principal, document_id)
            versions = await tx.documents.list_versions(principal.caller, document_id)
            return {
                "document_id": str(document_id),
                "versions": [version_view(version) for version in versions],
            }

    async def download(
        self, principal: KnowledgePrincipal, document_id: UUID, version: int
    ) -> tuple[bytes, str]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        async with self._uow(principal.caller) as tx:
            await self._visible(tx, principal, document_id)
            versions = await tx.documents.list_versions(principal.caller, document_id)
        found = next((item for item in versions if item.version == version), None)
        if found is None:
            raise VersionNotFound()
        try:
            stored = await self._objects.get(key=found.object_key, max_bytes=MAX_UPLOAD_BYTES + 1)
        except ObjectTooLarge:
            raise ObjectUnavailable("stored document exceeds the bounded read") from None
        return stored.data, found.mime_type.value

    async def list_chunks(
        self,
        principal: KnowledgePrincipal,
        document_id: UUID,
        *,
        index_revision: int | None,
    ) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        scope = principal.caller
        async with self._uow(scope) as tx:
            document, _ = await self._visible(tx, principal, document_id)
            kb = await tx.bases.get(scope, document.kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
            revision = kb.published_index_revision if index_revision is None else index_revision
            if revision is None:
                raise IndexNotReady(details={"kb_id": str(kb.kb_id)})
            if index_revision is not None and (
                await tx.index_revisions.get(scope, kb.kb_id, revision) is None
            ):
                raise IndexRevisionNotFound()
            chunks = await tx.chunks.list_for_document(scope, document_id, index_revision=revision)
            versions = {
                item.version_id: item
                for item in await tx.documents.list_versions(scope, document_id)
            }
            return chunk_list_view(
                document_id, index_revision=revision, chunks=chunks, versions=versions
            )

    async def get_chunk(self, principal: KnowledgePrincipal, chunk_id: UUID) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        scope = principal.caller
        visibility = actor_visibility(principal)
        async with self._uow(scope) as tx:
            chunk = await tx.chunks.get(scope, chunk_id)
            if chunk is None:
                raise ChunkNotFound()
            try:
                await self._visible(tx, principal, chunk.document_id)
            except DocumentNotFound:
                raise ChunkNotFound() from None
            version = await tx.documents.get_version(scope, chunk.version_id)
            if version is None or not visibility.permits(version.acl):
                raise ChunkNotFound()
            return chunk_view(chunk, version)

    async def update_chunk(
        self, principal: KnowledgePrincipal, chunk_id: UUID, *, idempotency_key: str
    ) -> NoReturn:
        """builtin-knowledge 不支持手工 chunk 管理：按能力声明显式拒绝，不触碰存储。"""

        del idempotency_key
        require_scopes(principal, KNOWLEDGE_SCOPE)
        raise CapabilityUnsupported("manual chunk management is not supported by builtin-knowledge")

    async def _visible(
        self, tx: KnowledgeSession, principal: KnowledgePrincipal, document_id: UUID
    ) -> tuple[Document, DocumentVersion]:
        scope = principal.caller
        document = await active_document(tx, scope, document_id)
        version = await current_version(tx, scope, document)
        if not actor_visibility(principal).permits(version.acl):
            raise DocumentNotFound()
        return document, version
