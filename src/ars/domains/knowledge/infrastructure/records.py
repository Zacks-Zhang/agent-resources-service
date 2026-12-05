"""RetrievalRecord 仓储：只保存查询摘要、过滤、命中引用与 provider 诊断，不含正文。"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.knowledge.domain.retrieval import RecordedHit, RetrievalRecord

from ._session import scope_parameters
from ._sql_runtime import INSERT_RECORD


class PostgresRetrievalRecordRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, record: RetrievalRecord) -> None:
        params = scope_parameters(record.caller) | {
            "record_id": record.record_id,
            "query_digest": record.query_digest,
            "query_length": record.query_length,
            "kb_ids": list(record.kb_ids),
            "index_revisions": canonical_bytes(record.index_revisions).decode(),
            "filter": canonical_bytes(record.filter).decode(),
            "top_k": record.top_k,
            "score_threshold": record.score_threshold,
            "retrieval_mode": record.retrieval_mode.value,
            "score_kind": record.score_kind.value,
            "hits": canonical_bytes([_hit(hit) for hit in record.hits]).decode(),
            "provider_id": record.provider_id,
            "diagnostics": canonical_bytes(record.diagnostics).decode(),
            "created_at": record.created_at,
        }
        await self._session.execute(text(INSERT_RECORD), params)


def _hit(hit: RecordedHit) -> dict[str, object]:
    return {
        "kb_id": str(hit.kb_id),
        "index_revision": hit.index_revision,
        "chunk_id": str(hit.chunk_id),
        "score": hit.score,
    }
