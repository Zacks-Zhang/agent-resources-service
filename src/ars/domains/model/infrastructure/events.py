"""模型域 outbox：aggregate_seq 在调用方持有聚合锁时按 COALESCE(MAX)+1 连续分配。"""

from __future__ import annotations

import json

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.model.domain.events import MODEL_EVENT_TYPES
from ars.domains.model.domain.scope import CallerScope
from ars.kernel.events.models import EventDraft

from ._session import ensure_scope, int_value

INSERT_EVENT = """
INSERT INTO model.model_events (
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, event_type, occurred_at,
    schema_version, trace_id, payload_json, payload_hash, published_at
) VALUES (
    'model', :tenant_id, :caller_id, :aggregate_id,
    (SELECT COALESCE(MAX(aggregate_seq), 0) + 1 FROM model.model_events
     WHERE domain = 'model' AND tenant_id = :tenant_id AND caller_id = :caller_id
       AND aggregate_id = :aggregate_id),
    :event_id, :event_type, :occurred_at, :schema_version, :trace_id,
    CAST(:payload_json AS jsonb), :payload_hash, NULL
)
RETURNING aggregate_seq
"""


class PostgresEventOutbox:
    """调用方须持有聚合锁（route 用 alias 行锁；invocation 聚合由单个请求顺序写入）。"""

    def __init__(self, session: AsyncSession, scope: CallerScope) -> None:
        self._session = session
        self._scope = scope

    async def append(self, draft: EventDraft) -> int:
        ensure_model_event(draft, self._scope)
        row = (
            (
                await self._session.execute(
                    text(INSERT_EVENT),
                    {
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
            )
            .mappings()
            .one()
        )
        return int_value(row, "aggregate_seq")


def ensure_model_event(draft: EventDraft, scope: CallerScope) -> None:
    """outbox 只接受四种 model 事件，且聚合必须属于会话绑定的 caller。"""

    if draft.aggregate.domain != "model" or draft.event_type not in MODEL_EVENT_TYPES:
        raise ValueError("outbox only accepts model domain events")
    ensure_scope(
        scope,
        CallerScope(tenant_id=draft.aggregate.tenant_id, caller_id=draft.aggregate.caller_id),
    )
