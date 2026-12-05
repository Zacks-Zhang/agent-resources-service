"""记忆 API 的请求模型：extra=forbid、字段必填（可空须显式 null）、datetime 必须 tz-aware。"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from ars.domains.memory.domain.enums import ActorKind, ItemKind, ProvenanceKind, Sensitivity

IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$"
_MUTABLE = frozenset({"content", "valid_from", "valid_until", "importance"})


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value


def _nonblank(value: str) -> str:
    """自由文本的共同入口校验：非空白且不含 NUL（PostgreSQL 文本不接受 \x00）。"""

    if not value.strip() or "\x00" in value:
        raise ValueError("must not be blank or contain NUL")
    return value


def _query_text(value: str) -> str:
    if not value.strip():
        raise ValueError("query must not be blank")
    if "\x00" in value:
        raise ValueError("query must not contain NUL")
    return value


AwareDateTime = Annotated[datetime, AfterValidator(_aware)]
QueryText = Annotated[str, Field(min_length=1, max_length=1024), AfterValidator(_query_text)]
SpaceId = Annotated[str, Field(pattern=IDENTIFIER_PATTERN, max_length=256)]
NonBlankText = Annotated[str, Field(min_length=1), AfterValidator(_nonblank)]
Reason = Annotated[NonBlankText, Field(max_length=512)]
Content = Annotated[NonBlankText, Field(max_length=16384)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SpaceCreateIn(_Model):
    space_id: SpaceId
    retention_days: int | None = Field(ge=1, le=36500)


class ActorIn(_Model):
    kind: ActorKind
    ref: Annotated[NonBlankText, Field(max_length=255)]


class EpisodeAppendIn(_Model):
    actor: ActorIn
    occurred_at: AwareDateTime
    source_ref: Annotated[NonBlankText, Field(max_length=1024)]
    sensitivity: Sensitivity
    content: Content


class ProvenanceIn(_Model):
    source_kind: ProvenanceKind
    source_ref: Annotated[NonBlankText, Field(max_length=1024)]
    episode_id: UUID | None

    @model_validator(mode="after")
    def _episode_shape(self) -> ProvenanceIn:
        if (self.source_kind is ProvenanceKind.EPISODE) != (self.episode_id is not None):
            raise ValueError("episode_id must be set exactly for episode provenance")
        return self


class ItemCreateIn(_Model):
    space_id: SpaceId
    kind: ItemKind
    content: Content
    valid_from: AwareDateTime
    valid_until: AwareDateTime | None
    importance: int = Field(ge=0, le=100)
    provenance: list[ProvenanceIn] = Field(max_length=16)

    @model_validator(mode="after")
    def _window(self) -> ItemCreateIn:
        if self.valid_until is not None and self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        return self


class ItemPatchIn(_Model):
    expected_revision: int = Field(ge=1)
    reason: Reason
    content: Content | None = None
    valid_from: AwareDateTime | None = None
    valid_until: AwareDateTime | None = None
    importance: int | None = Field(default=None, ge=0, le=100)

    @model_validator(mode="after")
    def _mutable_fields(self) -> ItemPatchIn:
        provided = self.model_fields_set & _MUTABLE
        if not provided:
            raise ValueError(
                "at least one of content, valid_from, valid_until, importance is required"
            )
        if "content" in provided and self.content is None:
            raise ValueError("content must not be null")
        if "valid_from" in provided and self.valid_from is None:
            raise ValueError("valid_from must not be null")
        if "importance" in provided and self.importance is None:
            raise ValueError("importance must not be null")
        return self


class ItemDeleteIn(_Model):
    reason: Reason


class ResolveIn(_Model):
    resolution: Literal["accepted", "rejected"]
    expected_current_revision: int = Field(ge=1)
    reason: Reason


class UserFilterIn(_Model):
    issuer: Annotated[NonBlankText, Field(max_length=255)]
    subject: Annotated[NonBlankText, Field(max_length=255)]


class AgentFilterIn(_Model):
    issuer: Annotated[NonBlankText, Field(max_length=255)]
    id: Annotated[NonBlankText, Field(max_length=255)]


class SessionFilterIn(_Model):
    issuer: Annotated[NonBlankText, Field(max_length=255)]
    id: Annotated[NonBlankText, Field(max_length=255)]
    epoch: Annotated[NonBlankText, Field(max_length=255)]


class SearchIn(_Model):
    """全部键必填：不需要的过滤显式传 null；valid_only 与 as_of 必须同时出现。"""

    space_id: SpaceId
    as_of: AwareDateTime | None
    valid_only: bool
    top_k: int = Field(ge=1, le=100)
    query: QueryText | None
    kind: ItemKind | None
    user: UserFilterIn | None
    agent: AgentFilterIn | None
    session: SessionFilterIn | None

    @model_validator(mode="after")
    def _consistent(self) -> SearchIn:
        if self.valid_only != (self.as_of is not None):
            raise ValueError("as_of must be set exactly when valid_only is true")
        return self


class ForgetIn(_Model):
    reason: Reason


class ExportIn(_Model):
    max_items: int = Field(ge=1, le=1000)
