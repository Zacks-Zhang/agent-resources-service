"""记忆 API 的响应模型（规格 §8）；仅用于 OpenAPI 文档，线上正文由应用视图直接输出。"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

ScopeOut = dict[str, dict[str, str] | None]


class CapabilitiesOut(BaseModel):
    provider_id: str
    protocol_version: str
    supports_vector_search: bool
    supports_extraction: bool
    supports_external_forget: bool
    max_top_k: int


class SpaceOut(BaseModel):
    space_id: str
    status: str
    retention_days: int | None
    revision: int
    created_at: datetime
    updated_at: datetime


class ActorOut(BaseModel):
    kind: str
    ref: str


class EpisodeOut(BaseModel):
    episode_id: UUID
    space_id: str
    actor: ActorOut
    occurred_at: datetime
    observed_at: datetime
    source_ref: str
    sensitivity: str
    content: str
    content_digest: str


class ProvenanceOut(BaseModel):
    provenance_id: UUID
    source_kind: str
    source_ref: str
    episode_id: UUID | None


class ItemOut(BaseModel):
    item_id: UUID
    space_id: str
    kind: str
    content: str
    scope: ScopeOut
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    status: str
    revision: int
    observed_at: datetime
    created_at: datetime
    updated_at: datetime
    tombstoned_at: datetime | None
    provenance: list[ProvenanceOut]


class RevisionOut(BaseModel):
    revision: int
    parent_revision: int | None
    change_type: str
    state: str
    resolution: str
    content: str
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    item_status: str
    reason: str
    actor_ref: str
    created_at: datetime


class RevisionListOut(BaseModel):
    item_id: UUID
    revisions: list[RevisionOut]
    next_after_revision: int | None


class SearchItemOut(BaseModel):
    item_id: UUID
    space_id: str
    kind: str
    content: str
    scope: ScopeOut
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    status: str
    revision: int
    observed_at: datetime
    updated_at: datetime


class SearchPageOut(BaseModel):
    space_id: str
    space_revision: int
    items: list[SearchItemOut]


class LeaseOut(BaseModel):
    lease_owner: str
    lease_epoch: int
    fencing_epoch: int
    acquired_at: datetime
    lease_expires_at: datetime
    heartbeat_at: datetime


class ProblemOut(BaseModel):
    type: str
    title: str
    status: int
    detail: str
    code: str
    request_id: str
    retryable: bool


class TaskOut(BaseModel):
    task_id: str
    tenant_id: str
    caller_id: str
    domain: Literal["memory"]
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
    extensions: dict[str, dict[str, object]]


class ExportItemOut(BaseModel):
    item: ItemOut
    revisions: list[RevisionOut]


class ExportDocumentOut(BaseModel):
    schema_version: str
    space_id: str
    generated_at: datetime
    item_count: int
    items: list[ExportItemOut]
