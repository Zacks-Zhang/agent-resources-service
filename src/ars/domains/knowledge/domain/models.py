"""知识库域模型：KnowledgeBase、IndexRevision、Document、DocumentVersion 与 Chunk。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from ars.kernel.events.models import digest

from ._validation import (
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_optional_aware,
    ensure_text,
    require_instance,
)
from .enums import (
    CleanupStatus,
    DocumentStatus,
    IndexRevisionStatus,
    KnowledgeBaseStatus,
    MimeKind,
    ParseStatus,
    RetrievalMode,
    SourceKind,
)
from .scope import AclRef, CallerScope

DOMAIN = "knowledge"
PROVIDER_ID = "builtin-knowledge"
PROVIDER_REVISION = "1.0.0"
BUILTIN_PARSER = "builtin-text-markdown"
FILTER_VERSION = "acl-v1"
_VERSION = re.compile(r"[1-9][0-9]*\.[0-9]+\.[0-9]+")
MIN_CHUNK_CHARS = 64
MAX_CHUNK_CHARS = 8192
MAX_TOP_K = 100


@dataclass(frozen=True, slots=True)
class ChunkingConfig:
    max_chars: int = 1200
    overlap_chars: int = 0

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_chars, bool)
            or not isinstance(self.max_chars, int)
            or not MIN_CHUNK_CHARS <= self.max_chars <= MAX_CHUNK_CHARS
        ):
            raise ValueError(f"max_chars must be between {MIN_CHUNK_CHARS} and {MAX_CHUNK_CHARS}")
        if (
            isinstance(self.overlap_chars, bool)
            or not isinstance(self.overlap_chars, int)
            or not 0 <= self.overlap_chars < self.max_chars // 2
        ):
            raise ValueError("overlap_chars must be between 0 and half of max_chars")


@dataclass(frozen=True, slots=True)
class IndexConfig:
    """完整可重建的索引配置：解析器与版本、切分、embedding 模型版本（D03 固定为空）与过滤版本。"""

    chunking: ChunkingConfig = field(default_factory=ChunkingConfig)
    parser: str = BUILTIN_PARSER
    parser_version: str = "1.0.0"
    embedding_model: str | None = None
    filter_version: str = FILTER_VERSION
    config_digest: str = field(init=False)

    def __post_init__(self) -> None:
        if self.parser != BUILTIN_PARSER:
            raise ValueError("only the builtin text/markdown parser is supported")
        if _VERSION.fullmatch(self.parser_version) is None:
            raise ValueError("parser_version must be a semantic version")
        if self.embedding_model is not None:
            raise ValueError("embedding_model is not supported in this release")
        if self.filter_version != FILTER_VERSION:
            raise ValueError("filter_version must be acl-v1")
        require_instance(self.chunking, ChunkingConfig, "chunking")
        object.__setattr__(self, "config_digest", digest(self.to_mapping()))

    def to_mapping(self) -> dict[str, object]:
        return {
            "parser": self.parser,
            "parser_version": self.parser_version,
            "chunking": {
                "max_chars": self.chunking.max_chars,
                "overlap_chars": self.chunking.overlap_chars,
            },
            "embedding_model": self.embedding_model,
            "filter_version": self.filter_version,
        }


@dataclass(frozen=True, slots=True)
class KnowledgeBase:
    caller: CallerScope
    kb_id: UUID
    name: str
    retrieval_mode: RetrievalMode
    default_top_k: int
    target_index_revision: int
    published_index_revision: int | None
    status: KnowledgeBaseStatus
    revision: int
    cleanup_status: CleanupStatus
    created_at: datetime
    updated_at: datetime
    tombstoned_at: datetime | None = None
    provider_id: str = PROVIDER_ID
    provider_revision: str = PROVIDER_REVISION

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        require_instance(self.kb_id, UUID, "kb_id")
        ensure_text(self.name, "name", limit=255)
        require_instance(self.retrieval_mode, RetrievalMode, "retrieval_mode")
        if isinstance(self.default_top_k, bool) or not 1 <= self.default_top_k <= MAX_TOP_K:
            raise ValueError(f"default_top_k must be between 1 and {MAX_TOP_K}")
        if self.target_index_revision < 1:
            raise ValueError("target_index_revision must be positive")
        if self.published_index_revision is not None and self.published_index_revision < 1:
            raise ValueError("published_index_revision must be positive")
        require_instance(self.status, KnowledgeBaseStatus, "status")
        if self.revision < 1:
            raise ValueError("revision must be positive")
        require_instance(self.cleanup_status, CleanupStatus, "cleanup_status")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.tombstoned_at, "tombstoned_at")
        if (self.status is KnowledgeBaseStatus.DELETED) != (self.tombstoned_at is not None):
            raise ValueError("tombstoned_at must be set exactly for a deleted knowledge base")
        active = self.status is KnowledgeBaseStatus.ACTIVE
        if active != (self.cleanup_status is CleanupStatus.NOT_REQUIRED):
            raise ValueError("cleanup_status must be not_required exactly for an active base")
        if self.provider_id != PROVIDER_ID or self.provider_revision != PROVIDER_REVISION:
            raise ValueError("only builtin-knowledge@1.0.0 is supported")
        ensure_identifier(self.provider_id, "provider_id")


@dataclass(frozen=True, slots=True)
class IndexRevision:
    caller: CallerScope
    kb_id: UUID
    index_revision: int
    config: IndexConfig
    status: IndexRevisionStatus
    created_at: datetime
    published_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        require_instance(self.kb_id, UUID, "kb_id")
        if self.index_revision < 1:
            raise ValueError("index_revision must be positive")
        require_instance(self.config, IndexConfig, "config")
        require_instance(self.status, IndexRevisionStatus, "status")
        ensure_aware(self.created_at, "created_at")
        ensure_optional_aware(self.published_at, "published_at")
        if (self.status is IndexRevisionStatus.PUBLISHED) != (self.published_at is not None):
            raise ValueError("published_at must be set exactly for a published index revision")

    @property
    def config_digest(self) -> str:
        return self.config.config_digest


@dataclass(frozen=True, slots=True)
class Document:
    caller: CallerScope
    kb_id: UUID
    document_id: UUID
    title: str
    source_kind: SourceKind
    current_version: int | None
    status: DocumentStatus
    revision: int
    cleanup_status: CleanupStatus
    created_at: datetime
    updated_at: datetime
    tombstoned_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        require_instance(self.kb_id, UUID, "kb_id")
        require_instance(self.document_id, UUID, "document_id")
        ensure_text(self.title, "title", limit=1024)
        require_instance(self.source_kind, SourceKind, "source_kind")
        if self.current_version is not None and self.current_version < 1:
            raise ValueError("current_version must be positive")
        require_instance(self.status, DocumentStatus, "status")
        if self.revision < 1:
            raise ValueError("revision must be positive")
        require_instance(self.cleanup_status, CleanupStatus, "cleanup_status")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.tombstoned_at, "tombstoned_at")
        if (self.status is DocumentStatus.DELETED) != (self.tombstoned_at is not None):
            raise ValueError("tombstoned_at must be set exactly for a deleted document")
        active = self.status is DocumentStatus.ACTIVE
        if active != (self.cleanup_status is CleanupStatus.NOT_REQUIRED):
            raise ValueError("cleanup_status must be not_required exactly for an active document")


@dataclass(frozen=True, slots=True)
class DocumentVersion:
    """不可变内容版本；parse_status 是处理元数据，摄入 parse 阶段成功后由 pending 变为 parsed。"""

    caller: CallerScope
    kb_id: UUID
    document_id: UUID
    version_id: UUID
    version: int
    content_digest: str
    mime_type: MimeKind
    byte_size: int
    object_key: str
    acl: AclRef
    parse_status: ParseStatus
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        require_instance(self.kb_id, UUID, "kb_id")
        require_instance(self.document_id, UUID, "document_id")
        require_instance(self.version_id, UUID, "version_id")
        if self.version < 1:
            raise ValueError("version must be positive")
        ensure_digest(self.content_digest, "content_digest")
        require_instance(self.mime_type, MimeKind, "mime_type")
        if self.byte_size < 1:
            raise ValueError("byte_size must be positive")
        ensure_nonempty(self.object_key, "object_key")
        require_instance(self.acl, AclRef, "acl")
        require_instance(self.parse_status, ParseStatus, "parse_status")
        ensure_aware(self.created_at, "created_at")


@dataclass(frozen=True, slots=True)
class Chunk:
    caller: CallerScope
    kb_id: UUID
    document_id: UUID
    version_id: UUID
    index_revision: int
    chunk_id: UUID
    ordinal: int
    content: str
    structure_path: str
    start_offset: int
    end_offset: int
    token_count: int
    chunk_digest: str
    created_at: datetime
    embedding_model: str | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        for value, name in (
            (self.kb_id, "kb_id"),
            (self.document_id, "document_id"),
            (self.version_id, "version_id"),
            (self.chunk_id, "chunk_id"),
        ):
            require_instance(value, UUID, name)
        if self.index_revision < 1:
            raise ValueError("index_revision must be positive")
        if self.ordinal < 0:
            raise ValueError("ordinal must be non-negative")
        if not self.content or "\x00" in self.content:
            raise ValueError("content must be a non-empty string without NUL")
        if "\x00" in self.structure_path:
            raise ValueError("structure_path must not contain NUL")
        if self.start_offset < 0 or self.end_offset <= self.start_offset:
            raise ValueError("chunk offsets must satisfy 0 <= start < end")
        if self.token_count < 0:
            raise ValueError("token_count must be non-negative")
        ensure_digest(self.chunk_digest, "chunk_digest")
        if self.embedding_model is not None:
            raise ValueError("embedding_model is not supported in this release")
        ensure_aware(self.created_at, "created_at")
