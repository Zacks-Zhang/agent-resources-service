"""PostgreSQL 全文检索：ACL、active、index_revision、tsquery 与阈值全部下推到同一条 SQL。

每个 KB 单独一条语句并在事务内设置 statement_timeout；超时由 asyncpg 抛出
QueryCanceledError，原样交给应用层映射。返回前二次校验按 version_id 批量套用同一 ACL 谓词。
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.knowledge.domain.retrieval import ChunkHit, RetrievalQuery, VersionCheck
from ars.domains.knowledge.domain.scope import CallerScope

from ._rows import chunk_from_row
from ._session import float_value, scope_parameters, uuid_value
from ._sql import CHUNK_FIELDS, columns
from ._visibility import acl_clauses

TSQUERY = "websearch_to_tsquery('simple'::regconfig, CAST(:query AS text))"
RANK = f"ts_rank_cd(c.content_tsv, {TSQUERY}, 32)"

SET_TIMEOUT = "SELECT set_config('statement_timeout', :timeout, true)"

SEARCH_SQL = f"""
SELECT {columns(CHUNK_FIELDS, "c.")}, {RANK} AS score
FROM knowledge.chunks c
JOIN knowledge.documents d
  ON d.tenant_id = c.tenant_id AND d.caller_id = c.caller_id AND d.kb_id = c.kb_id
 AND d.document_id = c.document_id AND d.status = 'active'
JOIN knowledge.knowledge_bases k
  ON k.tenant_id = c.tenant_id AND k.caller_id = c.caller_id AND k.kb_id = c.kb_id
 AND k.status = 'active'
JOIN knowledge.document_versions v
  ON v.tenant_id = c.tenant_id AND v.caller_id = c.caller_id AND v.kb_id = c.kb_id
 AND v.document_id = c.document_id AND v.version_id = c.version_id
WHERE c.tenant_id = :tenant_id AND c.caller_id = :caller_id AND c.kb_id = :kb_id
  AND c.index_revision = :index_revision
  AND c.content_tsv @@ {TSQUERY}
  AND {RANK} >= :score_threshold
  AND {{acl}}
ORDER BY score DESC, c.chunk_id
LIMIT CAST(:top_k AS integer)
"""

VISIBLE_VERSIONS = """
SELECT v.version_id FROM knowledge.document_versions v
JOIN knowledge.documents d
  ON d.tenant_id = v.tenant_id AND d.caller_id = v.caller_id AND d.kb_id = v.kb_id
 AND d.document_id = v.document_id AND d.status = 'active'
JOIN knowledge.knowledge_bases k
  ON k.tenant_id = v.tenant_id AND k.caller_id = v.caller_id AND k.kb_id = v.kb_id
 AND k.status = 'active'
WHERE v.tenant_id = :tenant_id AND v.caller_id = :caller_id
  AND v.version_id = ANY(CAST(:version_ids AS uuid[]))
  AND {acl}
ORDER BY v.version_id
"""


class PostgresSearchRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def search(self, scope: CallerScope, request: RetrievalQuery) -> tuple[ChunkHit, ...]:
        """先设置事务级 statement_timeout（SET 不接受绑定参数，故用等价的 set_config）。"""

        await self._session.execute(
            text(SET_TIMEOUT),
            scope_parameters(scope) | {"timeout": f"{request.statement_timeout_ms}ms"},
        )
        params = scope_parameters(scope) | {
            "kb_id": request.kb_id,
            "index_revision": request.index_revision,
            "query": request.query,
            "score_threshold": request.score_threshold,
            "top_k": request.top_k,
        }
        clauses = acl_clauses("v.", request.acl, params)
        statement = SEARCH_SQL.replace("{acl}", " AND ".join(clauses))
        rows = (await self._session.execute(text(statement), params)).mappings().all()
        return tuple(
            ChunkHit(chunk=chunk_from_row(row), score=float_value(row, "score")) for row in rows
        )

    async def visible_version_ids(
        self, scope: CallerScope, check: VersionCheck
    ) -> tuple[UUID, ...]:
        params = scope_parameters(scope) | {"version_ids": list(check.version_ids)}
        clauses = acl_clauses("v.", check.acl, params)
        statement = VISIBLE_VERSIONS.replace("{acl}", " AND ".join(clauses))
        rows = (await self._session.execute(text(statement), params)).mappings().all()
        return tuple(uuid_value(row, "version_id") for row in rows)
