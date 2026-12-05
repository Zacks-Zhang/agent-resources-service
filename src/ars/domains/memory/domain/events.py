"""记忆域事件草稿构造器：payload 只含标识、revision、状态与计数，绝不含正文。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from uuid import uuid4

from ars.kernel.events.models import Aggregate, EventDraft

from .scope import CallerScope

FORBIDDEN_PAYLOAD_KEYS = frozenset({"content", "content_digest", "token", "assertion", "reason"})


def memory_event(
    caller: CallerScope,
    aggregate_id: str,
    event_type: str,
    payload: Mapping[str, object],
    *,
    occurred_at: datetime,
) -> EventDraft:
    """构造 domain=memory 的事件草稿；trace_id 由本函数生成，可用 dataclasses.replace 覆盖。"""

    if FORBIDDEN_PAYLOAD_KEYS.intersection(payload):
        raise ValueError(
            "memory event payload must not carry content, credentials or free-text reasons"
        )
    return EventDraft(
        aggregate=Aggregate(
            domain="memory",
            tenant_id=caller.tenant_id,
            caller_id=caller.caller_id,
            aggregate_id=aggregate_id,
        ),
        event_id=str(uuid4()),
        event_type=event_type,
        occurred_at=occurred_at,
        schema_version="1.0.0",
        trace_id=uuid4().hex,
        payload=payload,
    )
