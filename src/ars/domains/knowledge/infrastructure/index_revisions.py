"""IndexRevision 仓储：不可变配置插入、审计读取与发布状态迁移。"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.knowledge.domain.errors import IndexRevisionNotFound
from ars.domains.knowledge.domain.models import IndexRevision
from ars.domains.knowledge.domain.scope import CallerScope

from ._rows import index_revision_from_row
from ._session import row_count, scope_parameters
from ._sql import (
    INDEX_REVISION_BY_ID,
    INDEX_REVISIONS,
    INSERT_INDEX_REVISION,
    LATEST_INDEX_REVISION,
    UPDATE_INDEX_REVISION_STATUS,
)


class PostgresIndexRevisionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, revision: IndexRevision) -> None:
        await self._session.execute(text(INSERT_INDEX_REVISION), _parameters(revision))

    async def get(
        self, scope: CallerScope, kb_id: UUID, index_revision: int
    ) -> IndexRevision | None:
        return await self._one(INDEX_REVISION_BY_ID, scope, kb_id, index_revision)

    async def latest(self, scope: CallerScope, kb_id: UUID) -> IndexRevision | None:
        row = (
            (
                await self._session.execute(
                    text(LATEST_INDEX_REVISION), scope_parameters(scope) | {"kb_id": kb_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else index_revision_from_row(row)

    async def list(self, scope: CallerScope, kb_id: UUID) -> tuple[IndexRevision, ...]:
        rows = (
            (
                await self._session.execute(
                    text(INDEX_REVISIONS), scope_parameters(scope) | {"kb_id": kb_id}
                )
            )
            .mappings()
            .all()
        )
        return tuple(index_revision_from_row(row) for row in rows)

    async def set_status(
        self,
        scope: CallerScope,
        revision: IndexRevision,
        *,
        status: str,
        published_at: datetime | None,
    ) -> None:
        result = await self._session.execute(
            text(UPDATE_INDEX_REVISION_STATUS),
            scope_parameters(scope)
            | {
                "kb_id": revision.kb_id,
                "index_revision": revision.index_revision,
                "status": status,
                "published_at": published_at,
            },
        )
        if row_count(result) != 1:
            raise IndexRevisionNotFound("knowledge index revision is not found")

    async def _one(
        self, statement: str, scope: CallerScope, kb_id: UUID, index_revision: int
    ) -> IndexRevision | None:
        row = (
            (
                await self._session.execute(
                    text(statement),
                    scope_parameters(scope) | {"kb_id": kb_id, "index_revision": index_revision},
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else index_revision_from_row(row)


def _parameters(revision: IndexRevision) -> dict[str, object]:
    return scope_parameters(revision.caller) | {
        "kb_id": revision.kb_id,
        "index_revision": revision.index_revision,
        "config": canonical_bytes(revision.config.to_mapping()).decode(),
        "config_digest": revision.config_digest,
        "status": revision.status.value,
        "created_at": revision.created_at,
        "published_at": revision.published_at,
    }
