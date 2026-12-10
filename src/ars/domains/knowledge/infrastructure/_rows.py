"""数据库行到领域模型的映射；行值类型不符视为数据损坏并显式失败。"""

from __future__ import annotations

from collections.abc import Mapping

from ars.domains.knowledge.domain.enums import (
    CleanupStatus,
    DocumentStatus,
    IndexRevisionStatus,
    KnowledgeBaseStatus,
    MimeKind,
    ParseStatus,
    RetrievalMode,
    SourceKind,
    TaskKind,
    TaskStatus,
    UploadStatus,
)
from ars.domains.knowledge.domain.idempotency import StoredResponse
from ars.domains.knowledge.domain.models import (
    Chunk,
    ChunkingConfig,
    Document,
    DocumentVersion,
    IndexConfig,
    IndexRevision,
    KnowledgeBase,
)
from ars.domains.knowledge.domain.scope import AclRef, CallerScope
from ars.domains.knowledge.domain.tasks import KnowledgeTask, progress_from_mapping
from ars.domains.knowledge.domain.upload import UploadSession

from ._session import (
    datetime_value,
    int_value,
    json_object_value,
    optional_datetime,
    optional_int,
    optional_text,
    text_value,
    uuid_tuple_value,
    uuid_value,
)


def caller_of(row: Mapping[str, object]) -> CallerScope:
    return CallerScope(text_value(row, "tenant_id"), text_value(row, "caller_id"))


def base_from_row(row: Mapping[str, object]) -> KnowledgeBase:
    return KnowledgeBase(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        name=text_value(row, "name"),
        retrieval_mode=RetrievalMode(text_value(row, "retrieval_mode")),
        default_top_k=int_value(row, "default_top_k"),
        target_index_revision=int_value(row, "target_index_revision"),
        published_index_revision=optional_int(row, "published_index_revision"),
        status=KnowledgeBaseStatus(text_value(row, "status")),
        revision=int_value(row, "revision"),
        cleanup_status=CleanupStatus(text_value(row, "cleanup_status")),
        created_at=datetime_value(row, "created_at"),
        updated_at=datetime_value(row, "updated_at"),
        tombstoned_at=optional_datetime(row, "tombstoned_at"),
        provider_id=text_value(row, "provider_id"),
        provider_revision=text_value(row, "provider_revision"),
    )


def index_revision_from_row(row: Mapping[str, object]) -> IndexRevision:
    config = index_config_from_mapping(json_object_value(row, "config"))
    if text_value(row, "config_digest") != config.config_digest:
        raise ValueError("index revision config_digest does not match its stored config")
    return IndexRevision(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        index_revision=int_value(row, "index_revision"),
        config=config,
        status=IndexRevisionStatus(text_value(row, "status")),
        created_at=datetime_value(row, "created_at"),
        published_at=optional_datetime(row, "published_at"),
    )


def index_config_from_mapping(config: Mapping[str, object]) -> IndexConfig:
    chunking = config.get("chunking")
    if not isinstance(chunking, Mapping):
        raise TypeError("index config chunking must be an object")
    max_chars = chunking.get("max_chars")
    overlap_chars = chunking.get("overlap_chars")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int):
        raise TypeError("index config chunking.max_chars must be an integer")
    if isinstance(overlap_chars, bool) or not isinstance(overlap_chars, int):
        raise TypeError("index config chunking.overlap_chars must be an integer")
    embedding_model = config.get("embedding_model")
    if embedding_model is not None and not isinstance(embedding_model, str):
        raise TypeError("index config embedding_model must be text or null")
    return IndexConfig(
        chunking=ChunkingConfig(max_chars=max_chars, overlap_chars=overlap_chars),
        parser=_text_member(config, "parser"),
        parser_version=_text_member(config, "parser_version"),
        embedding_model=embedding_model,
        filter_version=_text_member(config, "filter_version"),
    )


def document_from_row(row: Mapping[str, object]) -> Document:
    return Document(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        document_id=uuid_value(row, "document_id"),
        title=text_value(row, "title"),
        source_kind=SourceKind(text_value(row, "source_kind")),
        current_version=optional_int(row, "current_version"),
        status=DocumentStatus(text_value(row, "status")),
        revision=int_value(row, "revision"),
        cleanup_status=CleanupStatus(text_value(row, "cleanup_status")),
        created_at=datetime_value(row, "created_at"),
        updated_at=datetime_value(row, "updated_at"),
        tombstoned_at=optional_datetime(row, "tombstoned_at"),
    )


def acl_from_row(row: Mapping[str, object]) -> AclRef:
    return AclRef(
        user_issuer=optional_text(row, "acl_user_issuer"),
        user_subject=optional_text(row, "acl_user_subject"),
        agent_issuer=optional_text(row, "acl_agent_issuer"),
        agent_id=optional_text(row, "acl_agent_id"),
        session_issuer=optional_text(row, "acl_session_issuer"),
        session_id=optional_text(row, "acl_session_id"),
        session_epoch=optional_text(row, "acl_session_epoch"),
    )


def version_from_row(row: Mapping[str, object]) -> DocumentVersion:
    return DocumentVersion(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        document_id=uuid_value(row, "document_id"),
        version_id=uuid_value(row, "version_id"),
        version=int_value(row, "version"),
        content_digest=text_value(row, "content_digest"),
        mime_type=MimeKind(text_value(row, "mime_type")),
        byte_size=int_value(row, "byte_size"),
        object_key=text_value(row, "object_key"),
        acl=acl_from_row(row),
        parse_status=ParseStatus(text_value(row, "parse_status")),
        created_at=datetime_value(row, "created_at"),
    )


def chunk_from_row(row: Mapping[str, object]) -> Chunk:
    return Chunk(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        document_id=uuid_value(row, "document_id"),
        version_id=uuid_value(row, "version_id"),
        index_revision=int_value(row, "index_revision"),
        chunk_id=uuid_value(row, "chunk_id"),
        ordinal=int_value(row, "ordinal"),
        content=text_value(row, "content"),
        structure_path=text_value(row, "structure_path"),
        start_offset=int_value(row, "start_offset"),
        end_offset=int_value(row, "end_offset"),
        token_count=int_value(row, "token_count"),
        chunk_digest=text_value(row, "chunk_digest"),
        created_at=datetime_value(row, "created_at"),
        embedding_model=optional_text(row, "embedding_model"),
    )


def upload_from_row(row: Mapping[str, object]) -> UploadSession:
    return UploadSession(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        document_id=uuid_value(row, "document_id"),
        version_id=uuid_value(row, "version_id"),
        upload_session_id=uuid_value(row, "upload_session_id"),
        title=text_value(row, "title"),
        mime_type=MimeKind(text_value(row, "mime_type")),
        declared_byte_size=int_value(row, "declared_byte_size"),
        declared_digest=text_value(row, "declared_digest"),
        object_key=text_value(row, "object_key"),
        status=UploadStatus(text_value(row, "status")),
        expires_at=datetime_value(row, "expires_at"),
        created_at=datetime_value(row, "created_at"),
    )


def task_from_row(row: Mapping[str, object]) -> KnowledgeTask:
    stages, failed_documents, basis_points = progress_from_mapping(
        json_object_value(row, "progress")
    )
    return KnowledgeTask(
        caller=caller_of(row),
        kb_id=uuid_value(row, "kb_id"),
        task_id=uuid_value(row, "task_id"),
        kind=TaskKind(text_value(row, "kind")),
        document_ids=uuid_tuple_value(row, "document_ids"),
        index_revision=optional_int(row, "index_revision"),
        status=TaskStatus(text_value(row, "status")),
        request_hash=text_value(row, "request_hash"),
        owner_digest=text_value(row, "owner_digest"),
        authz_context_hash=text_value(row, "authz_context_hash"),
        attempt=int_value(row, "attempt"),
        deadline_at=datetime_value(row, "deadline_at"),
        lease_owner=optional_text(row, "lease_owner"),
        lease_epoch=int_value(row, "lease_epoch"),
        fencing_epoch=int_value(row, "fencing_epoch"),
        acquired_at=optional_datetime(row, "acquired_at"),
        lease_expires_at=optional_datetime(row, "lease_expires_at"),
        heartbeat_at=optional_datetime(row, "heartbeat_at"),
        started_at=optional_datetime(row, "started_at"),
        finished_at=optional_datetime(row, "finished_at"),
        stages=stages,
        failed_documents=failed_documents,
        basis_points=basis_points,
        result_ref=optional_text(row, "result_ref"),
        error_code=optional_text(row, "error_code"),
        created_at=datetime_value(row, "created_at"),
        updated_at=datetime_value(row, "updated_at"),
    )


def stored_response_from_row(row: Mapping[str, object]) -> StoredResponse:
    return StoredResponse(
        operation=text_value(row, "operation"),
        idempotency_key=text_value(row, "idempotency_key"),
        request_hash=text_value(row, "request_hash"),
        status_code=int_value(row, "response_status"),
        body=json_object_value(row, "response_body"),
        principal_digest=text_value(row, "principal_digest"),
    )


def _text_member(config: Mapping[str, object], name: str) -> str:
    value = config.get(name)
    if not isinstance(value, str):
        raise TypeError(f"index config {name} must be text")
    return value
