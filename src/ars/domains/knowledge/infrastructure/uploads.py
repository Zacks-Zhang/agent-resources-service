"""UploadSession 仓储：插入、读取、行锁与 open → completed 的单次迁移。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.knowledge.domain.enums import UploadStatus
from ars.domains.knowledge.domain.errors import UploadSessionNotOpen
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.knowledge.domain.upload import UploadSession

from ._rows import upload_from_row
from ._session import row_count, scope_parameters
from ._sql_runtime import COMPLETE_UPLOAD, INSERT_UPLOAD, UPLOAD_BY_ID, UPLOAD_FOR_UPDATE


class PostgresUploadSessionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, session: UploadSession) -> None:
        await self._session.execute(text(INSERT_UPLOAD), _parameters(session))

    async def get(self, scope: CallerScope, upload_session_id: UUID) -> UploadSession | None:
        return await self._load(UPLOAD_BY_ID, scope, upload_session_id)

    async def get_for_update(
        self, scope: CallerScope, upload_session_id: UUID
    ) -> UploadSession | None:
        return await self._load(UPLOAD_FOR_UPDATE, scope, upload_session_id)

    async def complete(self, session: UploadSession) -> None:
        """对调用方已锁定的 open 会话执行 open → completed 的 CAS；已被完成/取消时失败关闭。"""

        if session.status is not UploadStatus.OPEN:
            raise ValueError("only an open session can be completed")
        result = await self._session.execute(
            text(COMPLETE_UPLOAD),
            scope_parameters(session.caller) | {"upload_session_id": session.upload_session_id},
        )
        if row_count(result) != 1:
            raise UploadSessionNotOpen("knowledge upload session is no longer open")

    async def _load(
        self, statement: str, scope: CallerScope, upload_session_id: UUID
    ) -> UploadSession | None:
        row = (
            (
                await self._session.execute(
                    text(statement),
                    scope_parameters(scope) | {"upload_session_id": upload_session_id},
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else upload_from_row(row)


def _parameters(session: UploadSession) -> dict[str, object]:
    return scope_parameters(session.caller) | {
        "kb_id": session.kb_id,
        "document_id": session.document_id,
        "version_id": session.version_id,
        "upload_session_id": session.upload_session_id,
        "title": session.title,
        "mime_type": session.mime_type.value,
        "declared_byte_size": session.declared_byte_size,
        "declared_digest": session.declared_digest,
        "object_key": session.object_key,
        "status": session.status.value,
        "expires_at": session.expires_at,
        "created_at": session.created_at,
    }
