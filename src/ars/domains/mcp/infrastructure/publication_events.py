"""Capability view publication outbox: kernel.events-compatible durable events."""

from __future__ import annotations

import json
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.scope import CallerScope
from ars.kernel.events.models import Aggregate, EventDraft

INSERT_EVENT = """
INSERT INTO mcp.capability_view_events (
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, event_type,
    occurred_at, schema_version, trace_id, payload_json, payload_hash, published_at
) VALUES (
    :domain, :tenant_id, :caller_id, :aggregate_id,
    (SELECT COALESCE(MAX(aggregate_seq), 0) + 1 FROM mcp.capability_view_events
     WHERE domain = :domain AND tenant_id = :tenant_id AND caller_id = :caller_id
       AND aggregate_id = :aggregate_id),
    :event_id, :event_type, :occurred_at, :schema_version, :trace_id,
    CAST(:payload_json AS jsonb), :payload_hash, NULL
)
"""


def publication_event(scope: CallerScope, head: ViewHead, actor: str) -> EventDraft:
    """构造 head 切换/快照发布事件；payload hash 与 kernel.events 一致。"""

    return EventDraft(
        aggregate=Aggregate(
            domain="mcp",
            tenant_id=scope.tenant_id,
            caller_id=scope.caller_id,
            aggregate_id=head.workspace_id,
        ),
        event_id=str(uuid4()),
        event_type="mcp.capability_view.published",
        occurred_at=head.updated_at,
        schema_version="1.0.0",
        trace_id=uuid4().hex,
        payload={
            "workspace_id": head.workspace_id,
            "head_epoch": head.head_epoch,
            "snapshot_revision": head.snapshot_revision,
            "snapshot_digest": head.snapshot_digest,
            "overlay_revision": head.overlay_revision,
            "overlay_digest": head.overlay_digest,
            "basis_digest": head.basis_digest,
            "updated_by": actor,
        },
    )


async def insert_publication_event(
    session: AsyncSession, scope: CallerScope, head: ViewHead, actor: str
) -> None:
    draft = publication_event(scope, head, actor)
    await session.execute(
        text(INSERT_EVENT),
        {
            "domain": draft.aggregate.domain,
            "tenant_id": draft.aggregate.tenant_id,
            "caller_id": draft.aggregate.caller_id,
            "aggregate_id": draft.aggregate.aggregate_id,
            "event_id": draft.event_id,
            "event_type": draft.event_type,
            "occurred_at": draft.occurred_at,
            "schema_version": draft.schema_version,
            "trace_id": draft.trace_id,
            "payload_json": json.dumps(draft.payload, sort_keys=True),
            "payload_hash": draft.payload_hash,
        },
    )
