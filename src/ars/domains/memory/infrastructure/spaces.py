"""MemorySpace 仓储：行锁、插入与 revision CAS。"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.domain.errors import SpaceUnavailable
from ars.domains.memory.domain.models import MemorySpace
from ars.domains.memory.domain.scope import CallerScope

from ._rows import space_from_row
from ._session import row_count, scope_parameters
from ._sql import INSERT_SPACE, LOCK_SPACE_IDENTITY, SPACE_BY_ID, SPACE_FOR_UPDATE, UPDATE_SPACE


class PostgresSpaceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def lock_identity(self, scope: CallerScope, space_id: str) -> None:
        """串行化同名 space 的 check-then-create；事务级 advisory lock，同一会话可重入。"""

        material = canonical_bytes(
            {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id, "space_id": space_id}
        ).decode()
        await self._session.execute(text(LOCK_SPACE_IDENTITY), {"material": material})

    async def get(self, scope: CallerScope, space_id: str) -> MemorySpace | None:
        return await self._load(SPACE_BY_ID, scope, space_id)

    async def get_for_update(self, scope: CallerScope, space_id: str) -> MemorySpace | None:
        return await self._load(SPACE_FOR_UPDATE, scope, space_id)

    async def insert(self, space: MemorySpace) -> None:
        await self._session.execute(text(INSERT_SPACE), _parameters(space))

    async def update(self, space: MemorySpace, *, expected_revision: int) -> None:
        result = await self._session.execute(
            text(UPDATE_SPACE), _parameters(space) | {"expected_revision": expected_revision}
        )
        if row_count(result) != 1:
            raise SpaceUnavailable("memory space revision changed while the row was locked")

    async def _load(self, statement: str, scope: CallerScope, space_id: str) -> MemorySpace | None:
        row = (
            (
                await self._session.execute(
                    text(statement), scope_parameters(scope) | {"space_id": space_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else space_from_row(row)


def _parameters(space: MemorySpace) -> dict[str, object]:
    return scope_parameters(space.caller) | {
        "space_id": space.space_id,
        "status": space.status.value,
        "retention_days": space.retention_days,
        "revision": space.revision,
        "forgotten_at": space.forgotten_at,
        "created_at": space.created_at,
        "updated_at": space.updated_at,
    }
