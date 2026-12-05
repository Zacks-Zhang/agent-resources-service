"""KnowledgeBase 仓储：行锁、插入、revision CAS 与 active 列表。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.knowledge.domain.errors import RevisionConflict
from ars.domains.knowledge.domain.models import KnowledgeBase
from ars.domains.knowledge.domain.ports import ListRequest
from ars.domains.knowledge.domain.scope import CallerScope

from ._rows import base_from_row
from ._session import row_count, scope_parameters
from ._sql import BASE_BY_ID, BASE_FOR_UPDATE, BASES_PAGE, INSERT_BASE, UPDATE_BASE


class PostgresKnowledgeBaseRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, scope: CallerScope, kb_id: UUID) -> KnowledgeBase | None:
        return await self._load(BASE_BY_ID, scope, kb_id)

    async def get_for_update(self, scope: CallerScope, kb_id: UUID) -> KnowledgeBase | None:
        return await self._load(BASE_FOR_UPDATE, scope, kb_id)

    async def insert(self, kb: KnowledgeBase) -> None:
        await self._session.execute(text(INSERT_BASE), _parameters(kb))

    async def update(self, kb: KnowledgeBase, *, expected_revision: int) -> None:
        result = await self._session.execute(
            text(UPDATE_BASE), _parameters(kb) | {"expected_revision": expected_revision}
        )
        if row_count(result) != 1:
            raise RevisionConflict("knowledge base revision changed while the row was locked")

    async def list(self, scope: CallerScope, request: ListRequest) -> tuple[KnowledgeBase, ...]:
        """只列 active 知识库；after 为上一页末尾 kb_id。"""

        params = scope_parameters(scope) | {"limit": request.limit}
        statement = BASES_PAGE.replace("{after}", "")
        if request.after is not None:
            statement = BASES_PAGE.replace("{after}", " AND kb_id > :after")
            params["after"] = request.after
        rows = (await self._session.execute(text(statement), params)).mappings().all()
        return tuple(base_from_row(row) for row in rows)

    async def _load(self, statement: str, scope: CallerScope, kb_id: UUID) -> KnowledgeBase | None:
        row = (
            (
                await self._session.execute(
                    text(statement), scope_parameters(scope) | {"kb_id": kb_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else base_from_row(row)


def _parameters(kb: KnowledgeBase) -> dict[str, object]:
    return scope_parameters(kb.caller) | {
        "kb_id": kb.kb_id,
        "name": kb.name,
        "provider_id": kb.provider_id,
        "provider_revision": kb.provider_revision,
        "retrieval_mode": kb.retrieval_mode.value,
        "default_top_k": kb.default_top_k,
        "target_index_revision": kb.target_index_revision,
        "published_index_revision": kb.published_index_revision,
        "status": kb.status.value,
        "revision": kb.revision,
        "cleanup_status": kb.cleanup_status.value,
        "tombstoned_at": kb.tombstoned_at,
        "created_at": kb.created_at,
        "updated_at": kb.updated_at,
    }
