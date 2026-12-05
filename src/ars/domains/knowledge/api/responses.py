"""知识 API 的响应模型；仅用于 OpenAPI 文档，线上正文由应用视图直接输出。"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel


class ProviderBindingOut(BaseModel):
    provider_id: str
    provider_revision: str


class RetrievalOut(BaseModel):
    retrieval_mode: str
    default_top_k: int


class KnowledgeBaseOut(BaseModel):
    kb_id: UUID
    name: str
    provider_binding: ProviderBindingOut
    retrieval: RetrievalOut
    target_index_revision: int
    published_index_revision: int | None
    status: str
    revision: int
    cleanup_status: str
    created_at: datetime
    updated_at: datetime
    tombstoned_at: datetime | None


class KbBindingOut(BaseModel):
    kb_id: UUID
    target_index_revision: int
    published_index_revision: int | None


class ChunkingOut(BaseModel):
    min_max_chars: int
    max_max_chars: int


class CapabilitiesOut(BaseModel):
    protocol_version: str
    provider_id: str
    provider_revision: str
    retrieval_modes: list[str]
    supported_mime_types: list[str]
    manual_chunk_management: bool
    rerank: bool
    vector_search: bool
    max_top_k: int
    max_upload_bytes: int
    max_document_chars: int
    chunking: ChunkingOut
    kb: KbBindingOut | None


class IndexConfigOut(BaseModel):
    parser: str
    parser_version: str
    chunking: dict[str, int]
    embedding_model: str | None
    filter_version: str


class IndexRevisionOut(BaseModel):
    kb_id: UUID
    index_revision: int
    config: IndexConfigOut
    config_digest: str
    status: str
    created_at: datetime
    published_at: datetime | None


class IndexRevisionListOut(BaseModel):
    kb_id: UUID
    index_revisions: list[IndexRevisionOut]


class KnowledgeBaseListOut(BaseModel):
    items: list[KnowledgeBaseOut]
    next_cursor: str | None


class DocumentOut(BaseModel):
    document_id: UUID
    kb_id: UUID
    title: str
    source_kind: str
    current_version: int | None
    status: str
    revision: int
    cleanup_status: str
    created_at: datetime
    updated_at: datetime
    tombstoned_at: datetime | None


class DocumentListOut(BaseModel):
    kb_id: UUID
    items: list[DocumentOut]
    next_cursor: str | None


class AclDimensionOut(BaseModel):
    issuer: str
    subject: str | None = None
    id: str | None = None
    epoch: str | None = None


class AclOut(BaseModel):
    user: AclDimensionOut | None
    agent: AclDimensionOut | None
    session: AclDimensionOut | None


class DocumentVersionOut(BaseModel):
    version_id: UUID
    document_id: UUID
    version: int
    content_digest: str
    mime_type: str
    byte_size: int
    acl: AclOut
    parse_status: str
    created_at: datetime


class DocumentVersionListOut(BaseModel):
    document_id: UUID
    versions: list[DocumentVersionOut]


class UploadOut(BaseModel):
    method: Literal["PUT"]
    url: str
    expires_at: datetime
    headers: dict[str, str]


class DeclaredOut(BaseModel):
    byte_size: int
    digest: str
    mime_type: str


class UploadSessionOut(BaseModel):
    upload_session_id: UUID
    kb_id: UUID
    document_id: UUID
    upload: UploadOut
    declared: DeclaredOut
    status: str


class ChunkOut(BaseModel):
    chunk_id: UUID
    document_id: UUID
    version_id: UUID
    index_revision: int
    ordinal: int
    content: str
    structure_path: str
    start_offset: int
    end_offset: int
    token_count: int
    chunk_digest: str
    citation_uri: str


class ChunkListOut(BaseModel):
    document_id: UUID
    index_revision: int
    chunks: list[ChunkOut]


class StageOut(BaseModel):
    name: str
    status: str
    processed: int
    total: int | None
    error_code: str | None


class FailedDocumentOut(BaseModel):
    document_id: UUID
    error_code: str


class LeaseOut(BaseModel):
    lease_owner: str
    lease_epoch: int
    fencing_epoch: int
    acquired_at: datetime
    lease_expires_at: datetime
    heartbeat_at: datetime


class ProgressOut(BaseModel):
    percent_basis_points: int


class ProblemOut(BaseModel):
    type: str
    title: str
    status: int
    detail: str
    code: str
    request_id: str
    retryable: bool


class KnowledgeTaskExtensionOut(BaseModel):
    kb_id: UUID
    kind: str
    document_ids: list[UUID]
    index_revision: int | None
    stages: list[StageOut]
    failed_documents: list[FailedDocumentOut]


class TaskOut(BaseModel):
    task_id: UUID
    tenant_id: str
    caller_id: str
    domain: Literal["knowledge"]
    operation: str
    status: str
    request_hash: str
    task_owner_identity_digest: str
    authz_context_hash: str
    attempt: int
    created_at: datetime
    updated_at: datetime
    deadline_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    lease: LeaseOut | None = None
    result_ref: str | None = None
    error: ProblemOut | None = None
    progress: ProgressOut
    extensions: dict[str, KnowledgeTaskExtensionOut]


class DocumentSummaryOut(BaseModel):
    title: str
    version_digest: str


class HitOut(BaseModel):
    chunk_id: UUID
    document_id: UUID
    version_id: UUID
    version: int
    ordinal: int
    text: str
    score: float
    structure_path: str
    start_offset: int
    end_offset: int
    token_count: int
    citation_uri: str
    document: DocumentSummaryOut


class GroupOut(BaseModel):
    kb_id: UUID
    index_revision: int
    hits: list[HitOut]


class DiagnosticsOut(BaseModel):
    provider_id: str
    plan: str
    statement_timeout_ms: int
    second_check: str


class RetrievalResponseOut(BaseModel):
    retrieval_record_id: UUID
    retrieval_mode: str
    score_kind: str
    groups: list[GroupOut]
    provider_diagnostics: DiagnosticsOut
