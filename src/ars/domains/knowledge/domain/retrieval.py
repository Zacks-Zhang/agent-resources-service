"""全文检索：查询、命中分组与 RetrievalRecord（不保存查询正文与 chunk 正文）。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from ._validation import (
    ensure_aware,
    ensure_digest,
    ensure_json_object,
    ensure_positive,
    require_instance,
)
from .enums import RetrievalMode, ScoreKind
from .models import MAX_TOP_K, Chunk
from .scope import AclVisibility, CallerScope


@dataclass(frozen=True, slots=True)
class RetrievalQuery:
    """单个 KB 的检索请求；acl 已收窄，index_revision 为该 KB 实际使用的发布版本。"""

    kb_id: UUID
    index_revision: int
    acl: AclVisibility
    query: str
    top_k: int
    score_threshold: float
    retrieval_mode: RetrievalMode
    statement_timeout_ms: int

    def __post_init__(self) -> None:
        require_instance(self.kb_id, UUID, "kb_id")
        if self.index_revision < 1:
            raise ValueError("index_revision must be positive")
        require_instance(self.acl, AclVisibility, "acl")
        if not self.query or "\x00" in self.query or not self.query.strip():
            raise ValueError("query must be a non-blank string without NUL")
        if isinstance(self.top_k, bool) or not 1 <= self.top_k <= MAX_TOP_K:
            raise ValueError(f"top_k must be between 1 and {MAX_TOP_K}")
        if not 0.0 <= self.score_threshold <= 1.0:
            raise ValueError("score_threshold must be between 0 and 1")
        require_instance(self.retrieval_mode, RetrievalMode, "retrieval_mode")
        if isinstance(self.statement_timeout_ms, bool) or self.statement_timeout_ms < 1:
            raise ValueError("statement_timeout_ms must be positive")


@dataclass(frozen=True, slots=True)
class VersionCheck:
    """返回前的二次校验请求：按 version id 重新读取并套用同一可见性规则。"""

    version_ids: tuple[UUID, ...]
    acl: AclVisibility

    def __post_init__(self) -> None:
        if not self.version_ids or any(not isinstance(value, UUID) for value in self.version_ids):
            raise ValueError("version_ids must be a non-empty tuple of UUIDs")
        require_instance(self.acl, AclVisibility, "acl")


@dataclass(frozen=True, slots=True)
class ChunkHit:
    chunk: Chunk
    score: float

    def __post_init__(self) -> None:
        require_instance(self.chunk, Chunk, "chunk")
        if not 0.0 <= self.score <= 1.0:
            raise ValueError("score must be between 0 and 1")


@dataclass(frozen=True, slots=True)
class RetrievalGroup:
    """一个 KB 的原始结果分组；score 只在同一 provider/配置内可比。"""

    kb_id: UUID
    index_revision: int
    score_kind: ScoreKind
    hits: tuple[ChunkHit, ...]

    def __post_init__(self) -> None:
        require_instance(self.kb_id, UUID, "kb_id")
        if self.index_revision < 1:
            raise ValueError("index_revision must be positive")
        require_instance(self.score_kind, ScoreKind, "score_kind")
        if any(not isinstance(hit, ChunkHit) for hit in self.hits):
            raise TypeError("hits must contain ChunkHit entries")


@dataclass(frozen=True, slots=True)
class RecordedHit:
    kb_id: UUID
    index_revision: int
    chunk_id: UUID
    score: float

    def __post_init__(self) -> None:
        require_instance(self.kb_id, UUID, "kb_id")
        require_instance(self.chunk_id, UUID, "chunk_id")
        if self.index_revision < 1 or not 0.0 <= self.score <= 1.0:
            raise ValueError("recorded hit is out of range")


@dataclass(frozen=True, slots=True)
class RetrievalRecord:
    """检索审计记录：只保存查询摘要、过滤、命中引用与 provider 诊断，不保存正文。"""

    caller: CallerScope
    record_id: UUID
    query_digest: str
    query_length: int
    kb_ids: tuple[UUID, ...]
    index_revisions: Mapping[str, int]
    filter: Mapping[str, object]
    top_k: int
    score_threshold: float
    retrieval_mode: RetrievalMode
    score_kind: ScoreKind
    hits: tuple[RecordedHit, ...]
    provider_id: str
    diagnostics: Mapping[str, object]
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        require_instance(self.record_id, UUID, "record_id")
        ensure_digest(self.query_digest, "query_digest")
        ensure_positive(self.query_length, "query_length")
        if not self.kb_ids or any(not isinstance(kb_id, UUID) for kb_id in self.kb_ids):
            raise ValueError("kb_ids must be a non-empty tuple of UUIDs")
        object.__setattr__(
            self, "index_revisions", ensure_json_object(self.index_revisions, "index_revisions")
        )
        object.__setattr__(self, "filter", ensure_json_object(self.filter, "filter"))
        ensure_positive(self.top_k, "top_k")
        require_instance(self.retrieval_mode, RetrievalMode, "retrieval_mode")
        require_instance(self.score_kind, ScoreKind, "score_kind")
        if any(not isinstance(hit, RecordedHit) for hit in self.hits):
            raise TypeError("hits must contain RecordedHit entries")
        object.__setattr__(self, "diagnostics", ensure_json_object(self.diagnostics, "diagnostics"))
        ensure_aware(self.created_at, "created_at")
