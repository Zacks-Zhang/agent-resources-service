"""PostgreSQL FTS 检索：scope 可见性、过滤、tombstone 与全文匹配全部下推到同一条 SQL。"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.models import MemoryItem, SearchQuery
from ars.domains.memory.domain.scope import CallerScope, NarrowedScope

from ._rows import item_from_row
from ._session import int_value, scope_parameters
from ._sql import ITEM_FIELDS, SCOPE, columns
from ._visibility import visibility_clauses

SPACE_REVISION_FOR_SHARE = f"""
SELECT revision FROM memory.memory_spaces
WHERE {SCOPE} AND space_id = :space_id
FOR SHARE
"""

TSQUERY = "plainto_tsquery('simple'::regconfig, CAST(:query AS text))"


class PostgresSearchRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def space_revision_for_share(self, scope: CallerScope, space_id: str) -> int | None:
        row = (
            (
                await self._session.execute(
                    text(SPACE_REVISION_FOR_SHARE), scope_parameters(scope) | {"space_id": space_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else int_value(row, "revision")

    async def search(
        self, narrowed: NarrowedScope, query: SearchQuery, *, now: datetime
    ) -> tuple[MemoryItem, ...]:
        """只返回 active、未 tombstone 且落在收窄 scope 内的条目；top_k 在 SQL 中生效。"""

        del now  # 有效性以业务时间 as_of 判定；参数保留在端口契约中。
        clauses = [
            "i.tenant_id = :tenant_id",
            "i.caller_id = :caller_id",
            "i.space_id = :space_id",
            "i.status = 'active'",
            "i.tombstoned_at IS NULL",
        ]
        params = scope_parameters(narrowed.scope.caller) | {"space_id": query.space_id}
        clauses.extend(
            visibility_clauses(
                "i.",
                narrowed.scope.ref,
                params,
                {"user": narrowed.user, "agent": narrowed.agent, "session": narrowed.session},
            )
        )
        if query.kind is not None:
            clauses.append("i.kind = :kind")
            params["kind"] = query.kind.value
        if query.valid_only:
            clauses.append(
                "i.valid_from <= :as_of AND (i.valid_until IS NULL OR i.valid_until > :as_of)"
            )
            params["as_of"] = query.as_of
        ranking = ""
        if query.query is not None:
            clauses.append(f"i.content_tsv @@ {TSQUERY}")
            params["query"] = query.query
            ranking = f"ts_rank(i.content_tsv, {TSQUERY}) DESC, "
        statement = (
            f"SELECT {columns(ITEM_FIELDS, 'i.')} FROM memory.memory_items i "
            f"WHERE {' AND '.join(clauses)} "
            f"ORDER BY {ranking}i.importance DESC, i.updated_at DESC, i.item_id "
            "LIMIT CAST(:top_k AS integer)"
        )
        params["top_k"] = query.top_k
        rows = (await self._session.execute(text(statement), params)).mappings().all()
        return tuple(item_from_row(row) for row in rows)
