"""模型域事件草稿构造器：payload 只含标识、revision、状态与计数，绝不含正文、密钥或端点。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from uuid import uuid4

from ars.kernel.events.models import Aggregate, EventDraft

from .scope import CallerScope

ROUTE_REVISION_PUBLISHED = "model.route_revision_published"
INVOCATION_STARTED = "model.invocation_started"
INVOCATION_COMPLETED = "model.invocation_completed"
INVOCATION_FAILED = "model.invocation_failed"
MODEL_EVENT_TYPES = frozenset(
    {ROUTE_REVISION_PUBLISHED, INVOCATION_STARTED, INVOCATION_COMPLETED, INVOCATION_FAILED}
)
FORBIDDEN_PAYLOAD_KEYS = frozenset(
    {
        "authorization",
        "base_url",
        "content",
        "documents",
        "embedding",
        "input",
        "messages",
        "query",
        "secret",
        "token",
    }
)


def alias_aggregate(alias: str) -> str:
    return f"alias:{alias}"


def invocation_aggregate(invocation_id: str) -> str:
    return f"invocation:{invocation_id}"


def model_event(
    caller: CallerScope,
    aggregate_id: str,
    event_type: str,
    payload: Mapping[str, object],
    *,
    occurred_at: datetime,
) -> EventDraft:
    """构造 domain=model 的事件草稿；trace_id 由本函数生成，可用 dataclasses.replace 覆盖。"""

    if event_type not in MODEL_EVENT_TYPES:
        raise ValueError("unsupported model event type")
    if _contains_forbidden(payload):
        raise ValueError("model event payload must not carry bodies, credentials or endpoints")
    return EventDraft(
        aggregate=Aggregate(
            domain="model",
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


def _contains_forbidden(value: object) -> bool:
    if isinstance(value, Mapping):
        return bool(FORBIDDEN_PAYLOAD_KEYS.intersection(value)) or any(
            _contains_forbidden(item) for item in value.values()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_forbidden(item) for item in value)
    return False
