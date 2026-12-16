"""Skill 域事件草稿构造器。

payload 只含标识、状态与计数，绝不含正文、脚本内容或凭据；事件域固定为
``skill``，聚合内序号由调用方按 ``(domain, tenant, caller, aggregate_id)``
连续分配。
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from uuid import uuid4

from ars.kernel.events.models import Aggregate, EventDraft

from .artifact_scope import CallerScope, ensure_aware

__all__ = ["FORBIDDEN_PAYLOAD_KEYS", "skill_event"]

FORBIDDEN_PAYLOAD_KEYS = frozenset(
    {"content", "script", "manifest", "token", "assertion", "secret", "credential"}
)


def skill_event(
    caller: CallerScope,
    aggregate_id: str,
    event_type: str,
    payload: Mapping[str, object],
    *,
    occurred_at: datetime,
) -> EventDraft:
    """构造 domain=skill 的事件草稿；trace_id 由本函数生成。"""

    if FORBIDDEN_PAYLOAD_KEYS.intersection(payload):
        raise ValueError(
            "skill event payload must not carry content, scripts, manifests or credentials"
        )
    ensure_aware(occurred_at, "occurred_at")
    return EventDraft(
        aggregate=Aggregate(
            domain="skill",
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
