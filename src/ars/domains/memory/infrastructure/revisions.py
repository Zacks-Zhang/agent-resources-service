"""MemoryRevision 仓储：不可变插入、审计读取与 competing 状态更新。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.enums import Resolution, RevisionState
from ars.domains.memory.domain.errors import RevisionNotFound
from ars.domains.memory.domain.models import MemoryRevision
from ars.domains.memory.domain.scope import CallerScope

from ._rows import revision_from_row
from ._session import int_value, row_count, scope_parameters, uuid_value
from ._sql import (
    INSERT_REVISION,
    NEXT_REVISION,
    REVISION_BY_NUMBER,
    REVISIONS_FIRST_BY_ITEM,
    REVISIONS_FOR_ITEMS,
    REVISIONS_PAGE_BY_ITEM,
    UPDATE_REVISION_STATE,
)


class PostgresRevisionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, revision: MemoryRevision) -> None:
        await self._session.execute(text(INSERT_REVISION), _parameters(revision))

    async def list_page(
        self, scope: CallerScope, item_id: UUID, *, after_revision: int, page_size: int
    ) -> tuple[MemoryRevision, ...]:
        """读取 revision > after_revision 的至多 page_size + 1 行，供 keyset 探测下一页。"""

        rows = (
            (
                await self._session.execute(
                    text(REVISIONS_PAGE_BY_ITEM),
                    scope_parameters(scope)
                    | {
                        "item_id": item_id,
                        "after_revision": after_revision,
                        "limit": page_size + 1,
                    },
                )
            )
            .mappings()
            .all()
        )
        return tuple(revision_from_row(row) for row in rows)

    async def first(self, scope: CallerScope, item_id: UUID) -> MemoryRevision | None:
        row = (
            (
                await self._session.execute(
                    text(REVISIONS_FIRST_BY_ITEM),
                    scope_parameters(scope) | {"item_id": item_id},
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else revision_from_row(row)

    async def get(self, scope: CallerScope, item_id: UUID, revision: int) -> MemoryRevision | None:
        row = (
            (
                await self._session.execute(
                    text(REVISION_BY_NUMBER),
                    scope_parameters(scope) | {"item_id": item_id, "revision": revision},
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else revision_from_row(row)

    async def update_state(
        self,
        scope: CallerScope,
        item_id: UUID,
        revision: int,
        *,
        state: RevisionState,
        resolution: Resolution,
    ) -> None:
        result = await self._session.execute(
            text(UPDATE_REVISION_STATE),
            scope_parameters(scope)
            | {
                "item_id": item_id,
                "revision": revision,
                "state": state.value,
                "resolution": resolution.value,
            },
        )
        if row_count(result) != 1:
            raise RevisionNotFound("memory revision is not found")

    async def next_revision(self, scope: CallerScope, item_id: UUID) -> int:
        """调用方已持有 item 行锁；返回 MAX(revision)+1。"""

        row = (
            (
                await self._session.execute(
                    text(NEXT_REVISION), scope_parameters(scope) | {"item_id": item_id}
                )
            )
            .mappings()
            .one()
        )
        return int_value(row, "next_revision")

    async def revisions_for_items(
        self, scope: CallerScope, item_ids: Sequence[UUID]
    ) -> Mapping[UUID, tuple[MemoryRevision, ...]]:
        """批量加载 revision，避免导出时逐条查询；每个请求的 item_id 都有键。"""

        buckets: dict[UUID, list[MemoryRevision]] = {item_id: [] for item_id in item_ids}
        if not buckets:
            return {}
        rows = (
            (
                await self._session.execute(
                    text(REVISIONS_FOR_ITEMS),
                    scope_parameters(scope) | {"item_ids": list(buckets)},
                )
            )
            .mappings()
            .all()
        )
        for row in rows:
            buckets[uuid_value(row, "item_id")].append(revision_from_row(row))
        return {item_id: tuple(entries) for item_id, entries in buckets.items()}


def _parameters(revision: MemoryRevision) -> dict[str, object]:
    return scope_parameters(revision.caller) | {
        "space_id": revision.space_id,
        "item_id": revision.item_id,
        "revision": revision.revision,
        "parent_revision": revision.parent_revision,
        "change_type": revision.change_type.value,
        "state": revision.state.value,
        "resolution": revision.resolution.value,
        "content": revision.content,
        "valid_from": revision.valid_from,
        "valid_until": revision.valid_until,
        "importance": revision.importance,
        "item_status": revision.item_status.value,
        "reason": revision.reason,
        "actor_ref": revision.actor_ref,
        "created_at": revision.created_at,
    }
