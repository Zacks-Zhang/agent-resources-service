"""知识库域对象的线上 JSON 视图；时间统一 RFC3339 UTC，UUID 为字符串。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from ars.domains.knowledge.domain.models import (
    Chunk,
    Document,
    DocumentVersion,
    IndexRevision,
    KnowledgeBase,
)
from ars.domains.knowledge.domain.retrieval import RetrievalGroup, RetrievalRecord
from ars.domains.knowledge.domain.upload import UploadSession
from ars.domains.knowledge.providers.capabilities import ProviderCapabilities

__all__ = [
    "HitContext",
    "capabilities_view",
    "chunk_list_view",
    "chunk_view",
    "citation_uri",
    "document_view",
    "index_revision_list_view",
    "index_revision_view",
    "kb_view",
    "retrieval_view",
    "timestamp",
    "upload_session_view",
    "version_view",
]


def timestamp(value: datetime) -> str:
    """RFC3339 UTC，保留微秒以便与业务时间分别核对。"""

    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _optional_time(value: datetime | None) -> str | None:
    return None if value is None else timestamp(value)


def kb_view(kb: KnowledgeBase) -> dict[str, object]:
    return {
        "kb_id": str(kb.kb_id),
        "name": kb.name,
        "provider_binding": {
            "provider_id": kb.provider_id,
            "provider_revision": kb.provider_revision,
        },
        "retrieval": {
            "retrieval_mode": kb.retrieval_mode.value,
            "default_top_k": kb.default_top_k,
        },
        "target_index_revision": kb.target_index_revision,
        "published_index_revision": kb.published_index_revision,
        "status": kb.status.value,
        "revision": kb.revision,
        "cleanup_status": kb.cleanup_status.value,
        "created_at": timestamp(kb.created_at),
        "updated_at": timestamp(kb.updated_at),
        "tombstoned_at": _optional_time(kb.tombstoned_at),
    }


def capabilities_view(
    capabilities: ProviderCapabilities, kb: KnowledgeBase | None
) -> dict[str, object]:
    binding: dict[str, object] | None = None
    if kb is not None:
        binding = {
            "kb_id": str(kb.kb_id),
            "target_index_revision": kb.target_index_revision,
            "published_index_revision": kb.published_index_revision,
        }
    return {
        "protocol_version": capabilities.protocol_version,
        "provider_id": capabilities.provider_id,
        "provider_revision": capabilities.provider_revision,
        "retrieval_modes": list(capabilities.retrieval_modes),
        "supported_mime_types": list(capabilities.supported_mime_types),
        "manual_chunk_management": capabilities.manual_chunk_management,
        "rerank": capabilities.rerank,
        "vector_search": capabilities.vector_search,
        "max_top_k": capabilities.max_top_k,
        "max_upload_bytes": capabilities.max_upload_bytes,
        "max_document_chars": capabilities.max_document_chars,
        "chunking": {
            "min_max_chars": capabilities.min_max_chars,
            "max_max_chars": capabilities.max_max_chars,
        },
        "kb": binding,
    }


def index_revision_view(revision: IndexRevision) -> dict[str, object]:
    return {
        "kb_id": str(revision.kb_id),
        "index_revision": revision.index_revision,
        "config": dict(revision.config.to_mapping()),
        "config_digest": revision.config_digest,
        "status": revision.status.value,
        "created_at": timestamp(revision.created_at),
        "published_at": _optional_time(revision.published_at),
    }


def index_revision_list_view(kb_id: UUID, revisions: Sequence[IndexRevision]) -> dict[str, object]:
    return {
        "kb_id": str(kb_id),
        "index_revisions": [index_revision_view(revision) for revision in revisions],
    }


def document_view(document: Document) -> dict[str, object]:
    return {
        "document_id": str(document.document_id),
        "kb_id": str(document.kb_id),
        "title": document.title,
        "source_kind": document.source_kind.value,
        "current_version": document.current_version,
        "status": document.status.value,
        "revision": document.revision,
        "cleanup_status": document.cleanup_status.value,
        "created_at": timestamp(document.created_at),
        "updated_at": timestamp(document.updated_at),
        "tombstoned_at": _optional_time(document.tombstoned_at),
    }


def version_view(version: DocumentVersion) -> dict[str, object]:
    """不暴露 object_key；ACL 只以维度映射形式输出。"""

    return {
        "version_id": str(version.version_id),
        "document_id": str(version.document_id),
        "version": version.version,
        "content_digest": version.content_digest,
        "mime_type": version.mime_type.value,
        "byte_size": version.byte_size,
        "acl": dict(version.acl.to_mapping()),
        "parse_status": version.parse_status.value,
        "created_at": timestamp(version.created_at),
    }


def upload_session_view(
    session: UploadSession, *, url: str, url_expires_at: datetime
) -> dict[str, object]:
    """upload.expires_at 是预签名 URL 的失效时间；会话本身的完成期限由 complete 时校验。"""

    return {
        "upload_session_id": str(session.upload_session_id),
        "kb_id": str(session.kb_id),
        "document_id": str(session.document_id),
        "upload": {
            "method": "PUT",
            "url": url,
            "expires_at": timestamp(url_expires_at),
            "headers": {"Content-Type": session.mime_type.value},
        },
        "declared": {
            "byte_size": session.declared_byte_size,
            "digest": session.declared_digest,
            "mime_type": session.mime_type.value,
        },
        "status": session.status.value,
    }


def citation_uri(chunk: Chunk, version: DocumentVersion) -> str:
    return (
        f"urn:ars:knowledge:chunk:{chunk.kb_id}:{chunk.document_id}:{version.version}:"
        f"{chunk.chunk_id}:{chunk.index_revision}"
    )


def chunk_view(chunk: Chunk, version: DocumentVersion) -> dict[str, object]:
    return {
        "chunk_id": str(chunk.chunk_id),
        "document_id": str(chunk.document_id),
        "version_id": str(chunk.version_id),
        "index_revision": chunk.index_revision,
        "ordinal": chunk.ordinal,
        "content": chunk.content,
        "structure_path": chunk.structure_path,
        "start_offset": chunk.start_offset,
        "end_offset": chunk.end_offset,
        "token_count": chunk.token_count,
        "chunk_digest": chunk.chunk_digest,
        "citation_uri": citation_uri(chunk, version),
    }


def chunk_list_view(
    document_id: UUID,
    *,
    index_revision: int,
    chunks: Sequence[Chunk],
    versions: Mapping[UUID, DocumentVersion],
) -> dict[str, object]:
    return {
        "document_id": str(document_id),
        "index_revision": index_revision,
        "chunks": [chunk_view(chunk, versions[chunk.version_id]) for chunk in chunks],
    }


@dataclass(frozen=True, slots=True)
class HitContext:
    """命中所属文档的标题与版本，供检索视图标注来源。"""

    document: Document
    version: DocumentVersion


def retrieval_view(
    record: RetrievalRecord,
    groups: Sequence[RetrievalGroup],
    contexts: Mapping[UUID, HitContext],
    *,
    second_check: str,
    statement_timeout_ms: int,
) -> dict[str, object]:
    """跨 KB 保留分组与原始 score；provider_diagnostics 如实暴露超时与二次校验结果。"""

    return {
        "retrieval_record_id": str(record.record_id),
        "retrieval_mode": record.retrieval_mode.value,
        "score_kind": record.score_kind.value,
        "groups": [
            {
                "kb_id": str(group.kb_id),
                "index_revision": group.index_revision,
                "hits": [
                    _hit_view(hit.chunk, hit.score, contexts[hit.chunk.version_id])
                    for hit in group.hits
                ],
            }
            for group in groups
        ],
        "provider_diagnostics": {
            "provider_id": record.provider_id,
            "plan": "fts_pushdown",
            "statement_timeout_ms": statement_timeout_ms,
            "second_check": second_check,
        },
    }


def _hit_view(chunk: Chunk, score: float, context: HitContext) -> dict[str, object]:
    return {
        "chunk_id": str(chunk.chunk_id),
        "document_id": str(chunk.document_id),
        "version_id": str(chunk.version_id),
        "version": context.version.version,
        "ordinal": chunk.ordinal,
        "text": chunk.content,
        "score": score,
        "structure_path": chunk.structure_path,
        "start_offset": chunk.start_offset,
        "end_offset": chunk.end_offset,
        "token_count": chunk.token_count,
        "citation_uri": citation_uri(chunk, context.version),
        "document": {
            "title": context.document.title,
            "version_digest": context.version.content_digest,
        },
    }
