"""导出产物仓储：jsonb 文档按 caller 与 task 隔离。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.tasks import ExportArtifact

from ._rows import export_from_row
from ._session import scope_parameters
from ._sql import EXPORT_BY_TASK, INSERT_EXPORT


class PostgresExportRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, artifact: ExportArtifact) -> None:
        await self._session.execute(
            text(INSERT_EXPORT),
            scope_parameters(artifact.caller)
            | {
                "space_id": artifact.space_id,
                "task_id": artifact.task_id,
                "document": canonical_bytes(artifact.document).decode(),
                "byte_size": artifact.byte_size,
                "created_at": artifact.created_at,
            },
        )

    async def get(self, scope: CallerScope, task_id: UUID) -> ExportArtifact | None:
        row = (
            (
                await self._session.execute(
                    text(EXPORT_BY_TASK), scope_parameters(scope) | {"task_id": task_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else export_from_row(row)
