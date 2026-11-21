from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .models import Aggregate, StoredEvent, digest

EVENT_COLUMNS = """
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id,
    event_type, occurred_at, schema_version, trace_id, payload, payload_hash
"""


def json_text(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def event_from_row(row: Mapping[str, Any]) -> StoredEvent:
    payload = row["payload"]
    if isinstance(payload, str):
        payload = json.loads(payload)
    return StoredEvent(
        aggregate=Aggregate(
            domain=row["domain"],
            tenant_id=row["tenant_id"],
            caller_id=row["caller_id"],
            aggregate_id=row["aggregate_id"],
        ),
        aggregate_seq=row["aggregate_seq"],
        event_id=row["event_id"],
        event_type=row["event_type"],
        occurred_at=row["occurred_at"],
        schema_version=row["schema_version"],
        trace_id=row["trace_id"],
        payload=payload,
        payload_hash=row["payload_hash"],
    )


def inbox_matches(row: Mapping[str, Any], event: StoredEvent) -> bool:
    return (
        row["event_id"] == event.event_id
        and row["domain"] == event.aggregate.domain
        and row["aggregate_id"] == event.aggregate.aggregate_id
        and row["aggregate_seq"] == event.aggregate_seq
        and row["event_type"] == event.event_type
        and row["occurred_at"] == event.occurred_at
        and row["schema_version"] == event.schema_version
        and row["trace_id"] == event.trace_id
        and row["payload_hash"] == event.payload_hash
        and row["payload_hash"] == digest(event.payload)
    )
