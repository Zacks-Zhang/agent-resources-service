"""管理/诊断 API 的 wire 模型与转换。"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from ars.domains.mcp.api.container import HeadDiagnostics, RevokedKey, ViewDiagnostics
from ars.domains.mcp.application.ports import RefreshTask
from ars.domains.mcp.domain.keys import KeyEvent
from ars.domains.mcp.domain.overlay import RouteAvailabilityEntry


class ExpectedBaseIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    head_epoch: int = Field(ge=0)
    snapshot_revision: int = Field(ge=0)
    overlay_revision: int = Field(ge=0)


class RefreshRequestIn(BaseModel):
    """只接受 expected_base；额外成员由端点以 availability_not_accepted 拒绝。"""

    # 保留 extra="allow" 以便端点把任意额外成员统一映射为 availability_not_accepted；
    # 若改为 forbid 会落入 RequestValidationError，改变既有 422 invalid_request 契约。
    model_config = ConfigDict(extra="allow")

    expected_base: ExpectedBaseIn | None = None


class SigningKeyView(BaseModel):
    key_id: str
    key_revision: int
    state: str


class ControlFactsView(BaseModel):
    binding_control_revisions: dict[str, int]
    trust_view_revision: int
    health_revision: int


class HeadOut(BaseModel):
    head_epoch: int
    snapshot_revision: int
    snapshot_digest: str
    overlay_revision: int
    overlay_digest: str
    basis_digest: str
    control_facts: ControlFactsView
    signing_key: SigningKeyView
    signature_valid: bool
    usable: bool


class RouteOut(BaseModel):
    available: bool
    reason: str | None
    binding_control_revision: int
    trust_view_revision: int
    health_revision: int
    observed_at: datetime
    retry_after: datetime | None


class MappingOut(BaseModel):
    mapping_id: UUID
    capability_kind: str
    public_name: str
    route: RouteOut
    upstream_locator: str | None = None


class ViewOut(BaseModel):
    snapshot_revision: int
    overlay_revision: int
    snapshot_digest: str
    overlay_digest: str
    basis_digest: str
    mapping_count: int
    mappings: list[MappingOut]


class RefreshAcceptedOut(BaseModel):
    task_id: str
    status: Literal["queued", "running", "succeeded", "failed"]


class TaskOut(BaseModel):
    task_id: str
    status: str
    snapshot_revision: int | None
    error_code: str | None


class RevokeKeyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1)
    evidence_ref: str = Field(min_length=1)
    revocation_id: str | None = None


class RevokeKeyOut(BaseModel):
    key_id: str
    key_revision: int
    state: str
    event_id: str


class KeyEventOut(BaseModel):
    event_id: str
    key_revision: int
    state: str
    effective_at: datetime
    revocation_id: str | None
    reason: str
    evidence_ref: str


class ReplayOut(BaseModel):
    key_id: str
    events: list[KeyEventOut]
    next_after_revision: int


class BindingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    binding_id: str = Field(min_length=1)
    binding_revision: str = Field(min_length=1)
    source_type: str
    facade_contract_revision: str | None = None


class BindingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bindings: list[BindingIn]
    exposure_config_revision: int = Field(ge=0)
    alias_config_revision: int = Field(ge=0)


class BindingsOut(BaseModel):
    binding_count: int


def _route(entry: RouteAvailabilityEntry) -> RouteOut:
    return RouteOut(
        available=entry.available,
        reason=entry.reason.value if entry.reason is not None else None,
        binding_control_revision=entry.binding_control_revision,
        trust_view_revision=entry.trust_view_revision,
        health_revision=entry.health_revision,
        observed_at=entry.observed_at,
        retry_after=entry.retry_after,
    )


def head_response(diagnostics: HeadDiagnostics) -> HeadOut:
    handle = diagnostics.handle
    return HeadOut(
        head_epoch=handle.head_epoch,
        snapshot_revision=handle.snapshot_revision,
        snapshot_digest=handle.snapshot_digest,
        overlay_revision=handle.overlay_revision,
        overlay_digest=handle.overlay_digest,
        basis_digest=handle.basis_digest,
        control_facts=ControlFactsView(
            binding_control_revisions=dict(diagnostics.binding_control_revisions),
            trust_view_revision=diagnostics.trust_view_revision,
            health_revision=diagnostics.health_revision,
        ),
        signing_key=SigningKeyView(
            key_id=handle.signing_key_id,
            key_revision=handle.signing_key_revision,
            state=handle.key_state.value,
        ),
        signature_valid=handle.signature_valid,
        usable=handle.usable,
    )


def view_response(diagnostics: ViewDiagnostics, *, include_upstream: bool) -> ViewOut:
    routes = {entry.mapping_id: entry for entry in diagnostics.overlay.entries}
    mappings = []
    for mapping in diagnostics.snapshot.mappings:
        entry = routes.get(mapping.mapping_id)
        if entry is None:
            raise ValueError("overlay does not cover every snapshot mapping")
        mappings.append(
            MappingOut(
                mapping_id=mapping.mapping_id,
                capability_kind=mapping.capability_kind.value,
                public_name=mapping.public_name,
                route=_route(entry),
                upstream_locator=mapping.original_locator if include_upstream else None,
            )
        )
    return ViewOut(
        snapshot_revision=diagnostics.handle.snapshot_revision,
        overlay_revision=diagnostics.handle.overlay_revision,
        snapshot_digest=diagnostics.handle.snapshot_digest,
        overlay_digest=diagnostics.handle.overlay_digest,
        basis_digest=diagnostics.handle.basis_digest,
        mapping_count=diagnostics.overlay.mapping_count,
        mappings=mappings,
    )


def task_response(task: RefreshTask) -> TaskOut:
    return TaskOut(
        task_id=task.task_id,
        status=task.status,
        snapshot_revision=task.snapshot_revision,
        error_code=task.error_code,
    )


def revoke_response(revoked: RevokedKey) -> RevokeKeyOut:
    return RevokeKeyOut(
        key_id=revoked.key.key_id,
        key_revision=revoked.key.key_revision,
        state=revoked.key.state.value,
        event_id=revoked.event.event_id,
    )


def event_response(event: KeyEvent) -> KeyEventOut:
    return KeyEventOut(
        event_id=event.event_id,
        key_revision=event.key_revision,
        state=event.state.value,
        effective_at=event.effective_at,
        revocation_id=event.revocation_id,
        reason=event.reason,
        evidence_ref=event.evidence_ref,
    )


def replay_response(key_id: str, events: tuple[KeyEvent, ...], after_revision: int) -> ReplayOut:
    next_revision = events[-1].key_revision if events else after_revision
    return ReplayOut(
        key_id=key_id,
        events=[event_response(event) for event in events],
        next_after_revision=next_revision,
    )
