"""直接 SQL 种子：知识库、索引版本、文档/版本与 chunk，供 RLS、检索下推与 worker 恢复测试使用。"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast
from uuid import UUID, uuid4

from knowledge.text.runtime import KnowledgePostgres, caller_transaction
from knowledge.text.support import NOW, acl_columns
from sqlalchemy import text
from sqlalchemy.engine import CursorResult

from ars.domains.knowledge.domain import CallerScope


@dataclass(frozen=True)
class BaseSeed:
    """知识库种子：published 非 None 时同时把 index revision 标为 published。"""

    kb_id: UUID | None = None
    name: str = "seed-kb"
    target_index_revision: int = 1
    published_index_revision: int | None = None


@dataclass(frozen=True)
class DocumentSeed:
    """文档/版本种子；object_key 不对应真实对象，供只读检索与 RLS 场景使用。"""

    title: str = "seed document"
    acl: Mapping[str, Any] | None = None
    content: str = "seed content"
    document_id: UUID | None = None
    version_id: UUID | None = None
    status: str = "active"
    parse_status: str = "parsed"


@dataclass(frozen=True)
class ChunkSeed:
    """直接写入 chunk 所需的最小字段；digest 取正文 sha256，与幂等唯一键配套。"""

    content: str
    ordinal: int = 0
    structure_path: str = ""
    start_offset: int = 0
    token_count: int = 1

    @property
    def end_offset(self) -> int:
        return self.start_offset + len(self.content)

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.content.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SeededBase:
    kb_id: UUID
    document_id: UUID
    version_id: UUID


def content_digest(content: str) -> str:
    return "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()


async def seed_knowledge_base(
    postgres: KnowledgePostgres, scope: CallerScope, seed: BaseSeed = BaseSeed()
) -> UUID:
    """写入 active 知识库与其 index revision 1（building 或 published）。"""

    kb_id = seed.kb_id or uuid4()
    published = seed.published_index_revision
    async with caller_transaction(postgres.app_factory, scope) as session:
        await session.execute(
            text(
                """
                INSERT INTO knowledge.knowledge_bases (
                    tenant_id, caller_id, kb_id, name, provider_id, provider_revision,
                    retrieval_mode, default_top_k, target_index_revision, published_index_revision,
                    status, revision, cleanup_status, created_at, updated_at
                ) VALUES (
                    :tenant_id, :caller_id, :kb_id, :name, 'builtin-knowledge', '1.0.0',
                    'fulltext', 10, :target, :published, 'active', 1, 'not_required', :now, :now
                )
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "kb_id": kb_id,
                "name": seed.name,
                "target": seed.target_index_revision,
                "published": published,
                "now": NOW,
            },
        )
        await session.execute(
            text(
                """
                INSERT INTO knowledge.index_revisions (
                    tenant_id, caller_id, kb_id, index_revision, config, config_digest,
                    status, created_at, published_at
                ) VALUES (
                    :tenant_id, :caller_id, :kb_id, :index_revision, :config, :config_digest,
                    :status, :now, :published_at
                )
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "kb_id": kb_id,
                "index_revision": seed.target_index_revision,
                "config": "{}",
                "config_digest": "sha256:" + "0" * 64,
                "status": "published" if published else "building",
                "now": NOW,
                "published_at": NOW if published else None,
            },
        )
    return kb_id


async def seed_document(
    postgres: KnowledgePostgres,
    scope: CallerScope,
    kb_id: UUID,
    seed: DocumentSeed = DocumentSeed(),
) -> SeededBase:
    """写入文档与版本 1。"""

    document_id = seed.document_id or uuid4()
    version_id = seed.version_id or uuid4()
    object_key = (
        f"knowledge/{scope.tenant_id}/{scope.caller_id}/{kb_id}/{document_id}/{version_id}/seed"
    )
    async with caller_transaction(postgres.app_factory, scope) as session:
        await session.execute(
            text(
                """
                INSERT INTO knowledge.documents (
                    tenant_id, caller_id, kb_id, document_id, title, source_kind, current_version,
                    status, revision, cleanup_status, tombstoned_at, created_at, updated_at
                ) VALUES (
                    :tenant_id, :caller_id, :kb_id, :document_id, :title, 'text', 1,
                    :status, 1, :cleanup_status, :tombstoned_at, :now, :now
                )
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "kb_id": kb_id,
                "document_id": document_id,
                "title": seed.title,
                "status": seed.status,
                "cleanup_status": "not_required" if seed.status == "active" else "pending",
                "tombstoned_at": None if seed.status == "active" else NOW,
                "now": NOW,
            },
        )
        await session.execute(
            text(
                """
                INSERT INTO knowledge.document_versions (
                    tenant_id, caller_id, kb_id, document_id, version_id, version,
                    content_digest, mime_type, byte_size, object_key,
                    acl_user_issuer, acl_user_subject, acl_agent_issuer, acl_agent_id,
                    acl_session_issuer, acl_session_id, acl_session_epoch, parse_status, created_at
                ) VALUES (
                    :tenant_id, :caller_id, :kb_id, :document_id, :version_id, 1,
                    :content_digest, 'text/plain', :byte_size, :object_key,
                    :acl_user_issuer, :acl_user_subject, :acl_agent_issuer, :acl_agent_id,
                    :acl_session_issuer, :acl_session_id, :acl_session_epoch, :parse_status, :now
                )
                """
            ),
            {
                **acl_columns(seed.acl),
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "kb_id": kb_id,
                "document_id": document_id,
                "version_id": version_id,
                "content_digest": content_digest(seed.content),
                "byte_size": len(seed.content.encode("utf-8")),
                "object_key": object_key,
                "parse_status": seed.parse_status,
                "now": NOW,
            },
        )
    return SeededBase(kb_id, document_id, version_id)


async def seed_chunks(
    postgres: KnowledgePostgres,
    scope: CallerScope,
    seeded: SeededBase,
    entries: Sequence[ChunkSeed],
    *,
    index_revision: int = 1,
) -> tuple[UUID, ...]:
    """批量写入 chunk（content_tsv 由数据库生成）；返回 chunk_id 序列。"""

    ids = tuple(uuid4() for _ in entries)
    async with caller_transaction(postgres.app_factory, scope) as session:
        for chunk_id, entry in zip(ids, entries, strict=True):
            await session.execute(
                text(
                    """
                    INSERT INTO knowledge.chunks (
                        tenant_id, caller_id, kb_id, document_id, version_id, index_revision,
                        chunk_id, ordinal, content, structure_path, start_offset, end_offset,
                        token_count, chunk_digest, created_at
                    ) VALUES (
                        :tenant_id, :caller_id, :kb_id, :document_id, :version_id, :index_revision,
                        :chunk_id, :ordinal, :content, :structure_path, :start_offset, :end_offset,
                        :token_count, :chunk_digest, :now
                    )
                    """
                ),
                {
                    "tenant_id": scope.tenant_id,
                    "caller_id": scope.caller_id,
                    "kb_id": seeded.kb_id,
                    "document_id": seeded.document_id,
                    "version_id": seeded.version_id,
                    "index_revision": index_revision,
                    "chunk_id": chunk_id,
                    "ordinal": entry.ordinal,
                    "content": entry.content,
                    "structure_path": entry.structure_path,
                    "start_offset": entry.start_offset,
                    "end_offset": entry.end_offset,
                    "token_count": entry.token_count,
                    "chunk_digest": entry.digest,
                    "now": NOW,
                },
            )
    return ids


async def delete_chunks_from_ordinal(
    postgres: KnowledgePostgres, scope: CallerScope, version_id: UUID, *, ordinal: int
) -> int:
    """删除 ordinal >= N 的 chunk，模拟“前一 worker 只写入了前 N 个 chunk”的中断现场。"""

    async with caller_transaction(postgres.app_factory, scope) as session:
        result = await session.execute(
            text(
                "DELETE FROM knowledge.chunks "
                "WHERE version_id = :version_id AND ordinal >= :ordinal"
            ),
            {"version_id": version_id, "ordinal": ordinal},
        )
    return int(cast(CursorResult[Any], result).rowcount or 0)
