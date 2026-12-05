"""Chunk 仓储：按 (version, index_revision, chunk_digest) 幂等插入、读取与派生索引删除。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.knowledge.domain.models import Chunk
from ars.domains.knowledge.domain.scope import CallerScope

from ._rows import chunk_from_row
from ._session import row_count, scope_parameters
from ._sql import CHUNK_BY_ID, CHUNKS_BY_DOCUMENT, DELETE_CHUNKS_FOR_DOCUMENTS, INSERT_CHUNKS


class PostgresChunkRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert_many(self, scope: CallerScope, chunks: tuple[Chunk, ...]) -> int:
        """单条 INSERT … ON CONFLICT DO NOTHING；返回本次实际插入的行数。"""

        if not chunks:
            return 0
        if any(chunk.caller != scope for chunk in chunks):
            raise ValueError("every chunk must belong to the session caller scope")
        params = scope_parameters(scope) | {
            "kb_ids": [chunk.kb_id for chunk in chunks],
            "document_ids": [chunk.document_id for chunk in chunks],
            "version_ids": [chunk.version_id for chunk in chunks],
            "index_revisions": [chunk.index_revision for chunk in chunks],
            "chunk_ids": [chunk.chunk_id for chunk in chunks],
            "ordinals": [chunk.ordinal for chunk in chunks],
            "contents": [chunk.content for chunk in chunks],
            "structure_paths": [chunk.structure_path for chunk in chunks],
            "start_offsets": [chunk.start_offset for chunk in chunks],
            "end_offsets": [chunk.end_offset for chunk in chunks],
            "token_counts": [chunk.token_count for chunk in chunks],
            "chunk_digests": [chunk.chunk_digest for chunk in chunks],
            "created_ats": [chunk.created_at for chunk in chunks],
        }
        result = await self._session.execute(text(INSERT_CHUNKS), params)
        return row_count(result)

    async def get(self, scope: CallerScope, chunk_id: UUID) -> Chunk | None:
        row = (
            (
                await self._session.execute(
                    text(CHUNK_BY_ID), scope_parameters(scope) | {"chunk_id": chunk_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else chunk_from_row(row)

    async def list_for_document(
        self, scope: CallerScope, document_id: UUID, *, index_revision: int
    ) -> tuple[Chunk, ...]:
        rows = (
            (
                await self._session.execute(
                    text(CHUNKS_BY_DOCUMENT),
                    scope_parameters(scope)
                    | {"document_id": document_id, "index_revision": index_revision},
                )
            )
            .mappings()
            .all()
        )
        return tuple(chunk_from_row(row) for row in rows)

    async def delete_for_documents(
        self, scope: CallerScope, document_ids: tuple[UUID, ...], *, index_revision: int | None
    ) -> int:
        result = await self._session.execute(
            text(DELETE_CHUNKS_FOR_DOCUMENTS),
            scope_parameters(scope)
            | {"document_ids": list(document_ids), "index_revision": index_revision},
        )
        return row_count(result)
