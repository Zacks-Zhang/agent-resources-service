from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from ars.contracts.canonicalization import canonical_bytes

from .models import Aggregate, StoredEvent, digest

EVENT_COLUMNS = """
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id,
    event_type, occurred_at, schema_version, trace_id, payload, payload_source,
    payload_jcs, payload_hash
"""


def json_text(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def event_from_row(row: Mapping[str, Any]) -> StoredEvent:
    payload_source = row["payload_source"]
    if not isinstance(payload_source, str):
        raise ValueError("payload_source must be original JSON text")
    payload = json.loads(payload_source, object_pairs_hook=_unique_object)
    payload_jcs = row["payload_jcs"]
    if isinstance(payload_jcs, memoryview):
        payload_jcs = payload_jcs.tobytes()
    if not isinstance(payload_jcs, bytes):
        raise ValueError("payload_jcs must be bytes")
    canonical = canonical_bytes(payload)
    if canonical != payload_jcs:
        raise ValueError("payload_jcs does not match canonical payload")
    expected_hash = "sha256:" + hashlib.sha256(canonical).hexdigest()
    if row["payload_hash"] != expected_hash:
        raise ValueError("payload_hash does not match canonical payload")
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
