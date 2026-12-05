"""MemoryItem 仓储：条目、provenance、行锁与 revision CAS。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.errors import MemoryError
from ars.domains.memory.domain.models import ItemDetail, MemoryItem, Provenance
from ars.domains.memory.domain.scope import CallerScope, MemoryScopeRef

from ._rows import detail_from_rows, item_from_row, provenance_from_row
from ._session import row_count, scope_parameters, uuid_value
from ._sql import (
    ACTIVE_ITEMS_FOR_UPDATE,
    INSERT_ITEM,
    INSERT_PROVENANCE,
    ITEM_BY_ID,
    ITEM_FOR_UPDATE,
    PROVENANCE_BY_ITEM,
    PROVENANCE_FOR_ITEMS,
    UNFORGOTTEN_ITEMS_FOR_UPDATE,
    UPDATE_ITEM,
)
from ._visibility import visibility_clauses


class PostgresItemRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, item: MemoryItem, provenance: Sequence[Provenance]) -> None:
        await self._session.execute(text(INSERT_ITEM), _item_parameters(item))
        for entry in provenance:
            await self._session.execute(
                text(INSERT_PROVENANCE), _provenance_parameters(item, entry)
            )

    async def get(
        self, scope: CallerScope, item_id: UUID, *, visibility: MemoryScopeRef
    ) -> ItemDetail | None:
        row = await self._row(ITEM_BY_ID, scope, item_id, visibility)
        if row is None:
            return None
        provenance = (
            (
                await self._session.execute(
                    text(PROVENANCE_BY_ITEM),
                    scope_parameters(scope) | {"space_id": row["space_id"], "item_id": item_id},
                )
            )
            .mappings()
            .all()
        )
        return detail_from_rows(row, list(provenance))

    async def get_for_update(
        self, scope: CallerScope, item_id: UUID, *, visibility: MemoryScopeRef
    ) -> MemoryItem | None:
        row = await self._row(ITEM_FOR_UPDATE, scope, item_id, visibility)
        return None if row is None else item_from_row(row)

    async def update(self, item: MemoryItem, *, expected_revision: int) -> None:
        result = await self._session.execute(
            text(UPDATE_ITEM),
            _item_parameters(item)
            | {"expected_revision": expected_revision, "revision": item.revision},
        )
        if row_count(result) != 1:
            raise MemoryError("memory item revision changed while the row was locked")

    async def list_active_for_update(
        self, scope: CallerScope, space_id: str
    ) -> tuple[MemoryItem, ...]:
        rows = (
            (
                await self._session.execute(
                    text(ACTIVE_ITEMS_FOR_UPDATE), scope_parameters(scope) | {"space_id": space_id}
                )
            )
            .mappings()
            .all()
        )
        return tuple(item_from_row(row) for row in rows)

    async def list_unforgotten_for_update(
        self, scope: CallerScope, space_id: str
    ) -> tuple[MemoryItem, ...]:
        """导出用：锁定当前视图中全部未遗忘条目（active 与 invalidated）。"""

        rows = (
            (
                await self._session.execute(
                    text(UNFORGOTTEN_ITEMS_FOR_UPDATE),
                    scope_parameters(scope) | {"space_id": space_id},
                )
            )
            .mappings()
            .all()
        )
        return tuple(item_from_row(row) for row in rows)

    async def provenance_for_items(
        self, scope: CallerScope, item_ids: Sequence[UUID]
    ) -> Mapping[UUID, tuple[Provenance, ...]]:
        """批量加载 provenance，避免导出时逐条查询；每个请求的 item_id 都有键。"""

        buckets: dict[UUID, list[Provenance]] = {item_id: [] for item_id in item_ids}
        if not buckets:
            return {}
        rows = (
            (
                await self._session.execute(
                    text(PROVENANCE_FOR_ITEMS),
                    scope_parameters(scope) | {"item_ids": list(buckets)},
                )
            )
            .mappings()
            .all()
        )
        for row in rows:
            buckets[uuid_value(row, "item_id")].append(provenance_from_row(row))
        return {item_id: tuple(entries) for item_id, entries in buckets.items()}

    async def _row(
        self, statement: str, scope: CallerScope, item_id: UUID, visibility: MemoryScopeRef
    ) -> dict[str, object] | None:
        params = scope_parameters(scope) | {"item_id": item_id}
        clauses = visibility_clauses("i.", visibility, params)
        row = (
            (
                await self._session.execute(
                    text(statement.replace("{visibility}", " AND ".join(clauses))), params
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else dict(row)


def _item_parameters(item: MemoryItem) -> dict[str, object]:
    return scope_parameters(item.caller) | {
        "space_id": item.space_id,
        "item_id": item.item_id,
        "kind": item.kind.value,
        "content": item.content,
        "user_issuer": item.scope.user_issuer,
        "user_subject": item.scope.user_subject,
        "agent_issuer": item.scope.agent_issuer,
        "agent_id": item.scope.agent_id,
        "session_issuer": item.scope.session_issuer,
        "session_id": item.scope.session_id,
        "session_epoch": item.scope.session_epoch,
        "valid_from": item.valid_from,
        "valid_until": item.valid_until,
        "importance": item.importance,
        "status": item.status.value,
        "current_revision": item.revision,
        "tombstoned_at": item.tombstoned_at,
        "observed_at": item.observed_at,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


def _provenance_parameters(item: MemoryItem, entry: Provenance) -> dict[str, object]:
    return scope_parameters(item.caller) | {
        "space_id": item.space_id,
        "item_id": item.item_id,
        "provenance_id": entry.provenance_id,
        "source_kind": entry.source_kind.value,
        "source_ref": entry.source_ref,
        "episode_id": entry.episode_id,
        "created_at": item.created_at,
    }
