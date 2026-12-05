"""知识 API 的请求模型：extra=forbid、字段必填（可空须显式 null）、不接受隐式默认。"""

from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from ars.domains.knowledge.domain.enums import MimeKind, RetrievalMode
from ars.domains.knowledge.domain.models import (
    BUILTIN_PARSER,
    FILTER_VERSION,
    MAX_CHUNK_CHARS,
    MAX_TOP_K,
    MIN_CHUNK_CHARS,
    ChunkingConfig,
    IndexConfig,
)
from ars.domains.knowledge.providers.capabilities import MAX_DOCUMENT_CHARS

DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
_OVERLAP_LIMIT = 4095


def _nonblank(value: str) -> str:
    if not value.strip() or "\x00" in value:
        raise ValueError("must not be blank or contain NUL")
    return value


def _text(value: str) -> str:
    """正文类文本：非空且不含 NUL（PostgreSQL 文本不接受 \\x00），允许纯空白由解析阶段判定。"""

    if "\x00" in value:
        raise ValueError("must not contain NUL")
    return value


KbName = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_nonblank)]
Title = Annotated[str, Field(min_length=1, max_length=1024), AfterValidator(_nonblank)]
Content = Annotated[str, Field(min_length=1, max_length=MAX_DOCUMENT_CHARS), AfterValidator(_text)]
QueryText = Annotated[str, Field(min_length=1, max_length=1024), AfterValidator(_nonblank)]
Digest = Annotated[str, Field(pattern=DIGEST_PATTERN)]
Dimension = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_nonblank)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChunkingIn(_Model):
    max_chars: int = Field(ge=MIN_CHUNK_CHARS, le=MAX_CHUNK_CHARS)
    overlap_chars: int = Field(ge=0, le=_OVERLAP_LIMIT)

    @model_validator(mode="after")
    def _overlap_below_half(self) -> ChunkingIn:
        if self.overlap_chars >= self.max_chars // 2:
            raise ValueError("overlap_chars must be smaller than half of max_chars")
        return self

    def to_config(self) -> ChunkingConfig:
        return ChunkingConfig(max_chars=self.max_chars, overlap_chars=self.overlap_chars)


class IndexConfigIn(_Model):
    """完整可重建的索引配置；D03 只接受内建解析器、无 embedding 与 acl-v1 过滤。"""

    parser: Literal["builtin-text-markdown"]
    parser_version: Literal["1.0.0"]
    chunking: ChunkingIn
    embedding_model: None
    filter_version: Literal["acl-v1"]

    def to_config(self) -> IndexConfig:
        return IndexConfig(
            chunking=self.chunking.to_config(),
            parser=BUILTIN_PARSER,
            parser_version="1.0.0",
            embedding_model=None,
            filter_version=FILTER_VERSION,
        )


class RetrievalIn(_Model):
    retrieval_mode: str
    default_top_k: int = Field(ge=1, le=MAX_TOP_K)


class KnowledgeBaseCreateIn(_Model):
    name: KbName
    retrieval: RetrievalIn
    index_config: IndexConfigIn


class KnowledgeBasePatchIn(_Model):
    """name 与 retrieval 至少一项非 null；显式 null 表示不修改。"""

    expected_revision: int = Field(ge=1)
    name: KbName | None
    retrieval: RetrievalIn | None

    @model_validator(mode="after")
    def _at_least_one(self) -> KnowledgeBasePatchIn:
        if self.name is None and self.retrieval is None:
            raise ValueError("at least one of name, retrieval is required")
        return self


class IndexRevisionCreateIn(_Model):
    index_config: IndexConfigIn


class DocumentTextCreateIn(_Model):
    title: Title
    mime_type: MimeKind
    content: Content


class UploadSessionCreateIn(_Model):
    """byte_size 的上限由服务按 provider 能力判定（超过 → 413 upload_too_large）。"""

    title: Title
    mime_type: str
    byte_size: int = Field(ge=1, le=2_147_483_647)
    digest: Digest


class UserFilterIn(_Model):
    issuer: Dimension
    subject: Dimension


class AgentFilterIn(_Model):
    issuer: Dimension
    id: Dimension


class SessionFilterIn(_Model):
    issuer: Dimension
    id: Dimension
    epoch: Dimension


class FilterIn(_Model):
    """三个维度键都必填；不需要的过滤显式传 null。"""

    user: UserFilterIn | None
    agent: AgentFilterIn | None
    session: SessionFilterIn | None


class RetrievalQueryIn(_Model):
    """全部键必填；retrieval_mode/rerank 的能力拒绝由服务层以 capability_unsupported 表达。"""

    kb_ids: list[UUID] = Field(min_length=1, max_length=8)
    query: QueryText
    filter: FilterIn
    top_k: int = Field(ge=1, le=MAX_TOP_K)
    retrieval_mode: str
    score_threshold: float = Field(ge=0, le=1)
    index_revision: Annotated[int | None, Field(ge=1)]
    rerank: bool


def retrieval_mode_or_none(value: str) -> RetrievalMode | None:
    """把请求字符串映射为领域枚举；未知值返回 None 交由服务层按能力拒绝。"""

    return RetrievalMode(value) if value in {mode.value for mode in RetrievalMode} else None
