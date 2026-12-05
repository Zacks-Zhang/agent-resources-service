"""知识域事件草稿构造器：payload 只含标识、revision、状态与计数，绝不含正文。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from uuid import uuid4

from ars.kernel.events.models import Aggregate, EventDraft

from .scope import CallerScope

FORBIDDEN_PAYLOAD_KEYS = frozenset(
    {"content", "query", "title", "token", "assertion", "object_key", "presigned_url"}
)


def knowledge_event(
    caller: CallerScope,
    aggregate_id: str,
    event_type: str,
    payload: Mapping[str, object],
    *,
    occurred_at: datetime,
) -> EventDraft:
    """构造 domain=knowledge 的事件草稿；trace_id 由本函数生成。"""

    if FORBIDDEN_PAYLOAD_KEYS.intersection(payload):
        raise ValueError(
            "knowledge event payload must not carry content, titles, credentials or object keys"
        )
    return EventDraft(
        aggregate=Aggregate(
            domain="knowledge",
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


def kb_aggregate(kb_id: str) -> str:
    return f"kb:{kb_id}"


def document_aggregate(document_id: str) -> str:
    return f"document:{document_id}"


def task_aggregate(task_id: str) -> str:
    return f"task:{task_id}"
