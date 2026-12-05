"""Document / DocumentVersion 仓储：行锁、revision CAS、active 列表与解析状态。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.knowledge.domain.errors import RevisionConflict, VersionNotFound
from ars.domains.knowledge.domain.models import Document, DocumentVersion
from ars.domains.knowledge.domain.ports import ListRequest
from ars.domains.knowledge.domain.scope import CallerScope

from ._rows import document_from_row, version_from_row
from ._session import row_count, scope_parameters
from ._sql import (
    DOCUMENT_BY_ID,
    DOCUMENT_FOR_UPDATE,
    DOCUMENTS_ALL_FOR_UPDATE,
    DOCUMENTS_PAGE,
    INSERT_DOCUMENT,
    INSERT_VERSION,
    UPDATE_DOCUMENT,
    UPDATE_PARSE_STATUS,
    VERSION_BY_ID,
    VERSIONS_BY_DOCUMENT,
)


class PostgresDocumentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, document: Document) -> None:
        await self._session.execute(text(INSERT_DOCUMENT), _document_parameters(document))

    async def get(self, scope: CallerScope, document_id: UUID) -> Document | None:
        return await self._load(DOCUMENT_BY_ID, scope, document_id)

    async def get_for_update(self, scope: CallerScope, document_id: UUID) -> Document | None:
        return await self._load(DOCUMENT_FOR_UPDATE, scope, document_id)

    async def update(self, document: Document, *, expected_revision: int) -> None:
        result = await self._session.execute(
            text(UPDATE_DOCUMENT),
            _document_parameters(document) | {"expected_revision": expected_revision},
        )
        if row_count(result) != 1:
            raise RevisionConflict("document revision changed while the row was locked")

    async def list(self, scope: CallerScope, request: ListRequest) -> tuple[Document, ...]:
        """只列 active 文档；kb_id 可选，after 为上一页末尾 document_id。"""

        kb = " AND kb_id = :kb_id" if request.kb_id is not None else ""
        after = " AND document_id > :after" if request.after is not None else ""
        statement = DOCUMENTS_PAGE.replace("{kb}", kb).replace("{after}", after)
        params = scope_parameters(scope) | {"limit": request.limit}
        if request.kb_id is not None:
            params["kb_id"] = request.kb_id
        if request.after is not None:
            params["after"] = request.after
        rows = (await self._session.execute(text(statement), params)).mappings().all()
        return tuple(document_from_row(row) for row in rows)

    async def list_all_for_update(self, scope: CallerScope, kb_id: UUID) -> tuple[Document, ...]:
        """锁定知识库下全部文档（含已删除），供删除知识库时批量写 tombstone。"""

        rows = (
            (
                await self._session.execute(
                    text(DOCUMENTS_ALL_FOR_UPDATE), scope_parameters(scope) | {"kb_id": kb_id}
                )
            )
            .mappings()
            .all()
        )
        return tuple(document_from_row(row) for row in rows)

    async def insert_version(self, version: DocumentVersion) -> None:
        await self._session.execute(text(INSERT_VERSION), _version_parameters(version))

    async def get_version(self, scope: CallerScope, version_id: UUID) -> DocumentVersion | None:
        row = (
            (
                await self._session.execute(
                    text(VERSION_BY_ID), scope_parameters(scope) | {"version_id": version_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else version_from_row(row)

    async def list_versions(
        self, scope: CallerScope, document_id: UUID
    ) -> tuple[DocumentVersion, ...]:
        rows = (
            (
                await self._session.execute(
                    text(VERSIONS_BY_DOCUMENT),
                    scope_parameters(scope) | {"document_id": document_id},
                )
            )
            .mappings()
            .all()
        )
        return tuple(version_from_row(row) for row in rows)

    async def set_parse_status(self, scope: CallerScope, version_id: UUID, *, status: str) -> None:
        result = await self._session.execute(
            text(UPDATE_PARSE_STATUS),
            scope_parameters(scope) | {"version_id": version_id, "status": status},
        )
        if row_count(result) != 1:
            raise VersionNotFound("knowledge document version is not found")

    async def _load(self, statement: str, scope: CallerScope, document_id: UUID) -> Document | None:
        row = (
            (
                await self._session.execute(
                    text(statement), scope_parameters(scope) | {"document_id": document_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else document_from_row(row)


def _document_parameters(document: Document) -> dict[str, object]:
    return scope_parameters(document.caller) | {
        "kb_id": document.kb_id,
        "document_id": document.document_id,
        "title": document.title,
        "source_kind": document.source_kind.value,
        "current_version": document.current_version,
        "status": document.status.value,
        "revision": document.revision,
        "cleanup_status": document.cleanup_status.value,
        "tombstoned_at": document.tombstoned_at,
        "created_at": document.created_at,
        "updated_at": document.updated_at,
    }


def _version_parameters(version: DocumentVersion) -> dict[str, object]:
    acl = version.acl
    return scope_parameters(version.caller) | {
        "kb_id": version.kb_id,
        "document_id": version.document_id,
        "version_id": version.version_id,
        "version": version.version,
        "content_digest": version.content_digest,
        "mime_type": version.mime_type.value,
        "byte_size": version.byte_size,
        "object_key": version.object_key,
        "acl_user_issuer": acl.user_issuer,
        "acl_user_subject": acl.user_subject,
        "acl_agent_issuer": acl.agent_issuer,
        "acl_agent_id": acl.agent_id,
        "acl_session_issuer": acl.session_issuer,
        "acl_session_id": acl.session_id,
        "acl_session_epoch": acl.session_epoch,
        "parse_status": version.parse_status.value,
        "created_at": version.created_at,
    }
