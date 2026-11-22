from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.events import (
    Aggregate,
    DeliveryResult,
    DeliveryStatus,
    EventDraft,
    Publication,
    StoredEvent,
)
from ars.kernel.events._rows import event_from_row, inbox_matches, json_text
from ars.kernel.events.errors import ReplayIntegrityError, ResyncRequiredError
from ars.kernel.events.log import EventLogRepository
from ars.kernel.events.models import digest

NOW = datetime(2026, 1, 2, tzinfo=UTC)


def aggregate(**changes: Any) -> Aggregate:
    values: dict[str, Any] = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
    }
    return Aggregate(**(values | changes))


def draft(**changes: Any) -> EventDraft:
    values: dict[str, Any] = {
        "aggregate": aggregate(),
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": {"value": 1},
        "business_state": {"status": "created"},
    }
    return EventDraft(**(values | changes))


def stored(seq: int = 1, **changes: Any) -> StoredEvent:
    source = draft(**changes)
    return StoredEvent(
        aggregate=source.aggregate,
        aggregate_seq=seq,
        event_id=source.event_id,
        event_type=source.event_type,
        occurred_at=source.occurred_at,
        schema_version=source.schema_version,
        trace_id=source.trace_id,
        payload=source.payload,
        payload_hash=source.payload_hash or "",
    )


def stored_constructor(**changes: Any) -> StoredEvent:
    source = draft()
    values: dict[str, Any] = {
        "aggregate": source.aggregate,
        "aggregate_seq": 1,
        "event_id": source.event_id,
        "event_type": source.event_type,
        "occurred_at": source.occurred_at,
        "schema_version": source.schema_version,
        "trace_id": source.trace_id,
        "payload": source.payload,
        "payload_hash": source.payload_hash,
    }
    return StoredEvent(**(values | changes))


def test_draft_canonicalizes_digest_and_copies_json_objects() -> None:
    payload = {"b": [2, True], "a": None}
    event = draft(payload=payload)
    payload["a"] = "changed"

    assert event.payload == {"b": [2, True], "a": None}
    assert event.payload_hash == digest({"b": [2, True], "a": None})
    assert json_text(event.payload) == '{"a":null,"b":[2,true]}'


@pytest.mark.parametrize(
    "changes",
    [
        {"domain": "other"},
        {"tenant_id": ""},
        {"caller_id": "bad caller"},
        {"aggregate_id": "bad/aggregate"},
    ],
)
def test_aggregate_rejects_invalid_identity(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        aggregate(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"aggregate": object()},
        {"event_id": "bad/id"},
        {"event_type": "Bad Type"},
        {"occurred_at": datetime(2026, 1, 2)},
        {"schema_version": "v1"},
        {"trace_id": "0" * 32},
        {"trace_id": "g" * 32},
        {"payload": []},
        {"payload": {1: "non-string"}},
        {"payload": {"value": float("nan")}},
        {"business_state": []},
        {"payload_hash": "sha256:" + "0" * 64},
    ],
)
def test_draft_rejects_invalid_metadata_and_payload(changes: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        draft(**changes)


def test_stored_event_recomputes_hash_and_validates_sequence() -> None:
    assert stored().aggregate_seq == 1
    with pytest.raises(ValueError, match="positive"):
        stored(0)
    with pytest.raises(ValueError, match="positive"):
        stored(True)
    with pytest.raises(ValueError, match="payload_hash"):
        stored(payload_hash="sha256:" + "0" * 64)
    with pytest.raises(TypeError, match="Aggregate"):
        stored(aggregate=object())


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"aggregate": object()}, "Aggregate"),
        ({"event_type": "Bad Type"}, "event_type"),
        ({"schema_version": "v1"}, "schema_version"),
        ({"trace_id": "0" * 32}, "trace_id"),
        ({"trace_id": "g" * 32}, "trace_id"),
        ({"payload_hash": "not-a-digest"}, "payload_hash"),
        ({"payload_hash": "sha256:" + "0" * 64}, "payload_hash"),
    ],
)
def test_stored_event_does_not_trust_an_already_validated_draft(
    changes: dict[str, Any], message: str
) -> None:
    with pytest.raises((TypeError, ValueError), match=message):
        stored_constructor(**changes)


def test_publication_and_delivery_result_validate_lease() -> None:
    publication = Publication(stored(), "worker-a", 1, NOW)
    assert publication.epoch == 1
    assert DeliveryResult(DeliveryStatus.APPLIED, 1).last_applied_seq == 1
    with pytest.raises(ValueError, match="owner"):
        Publication(stored(), "bad owner", 1, NOW)
    with pytest.raises(ValueError, match="epoch"):
        Publication(stored(), "worker-a", 0, NOW)
    with pytest.raises(ValueError, match="epoch"):
        Publication(stored(), "worker-a", True, NOW)
    with pytest.raises(ValueError, match="timezone-aware"):
        Publication(stored(), "worker-a", 1, datetime(2026, 1, 2))


def test_event_from_row_accepts_json_text_and_object() -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload_source": '{"value":1}',
        "payload_jcs": canonical_bytes({"value": 1}),
        "payload_hash": digest({"value": 1}),
    }
    assert event_from_row(base | {"payload": {"value": 1}}) == stored()
    assert event_from_row(base | {"payload": '{"value":1}'}) == stored()
    assert (
        event_from_row(
            base
            | {"payload": {"value": 1}, "payload_jcs": memoryview(canonical_bytes({"value": 1}))}
        )
        == stored()
    )


@pytest.mark.parametrize(
    ("payload_jcs", "message"),
    (
        (b'{"value": 1}', "payload_jcs does not match"),
        ("not-bytes", "payload_jcs must be bytes"),
    ),
)
def test_event_from_row_rejects_noncanonical_bytes(payload_jcs: object, message: str) -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": {"value": 1},
        "payload_source": '{"value":1}',
        "payload_jcs": payload_jcs,
        "payload_hash": digest({"value": 1}),
    }
    with pytest.raises(ValueError, match=message):
        event_from_row(base)


def test_event_from_row_rejects_missing_original_source_text() -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": {"value": 1},
        "payload_source": None,
        "payload_jcs": canonical_bytes({"value": 1}),
        "payload_hash": digest({"value": 1}),
    }
    with pytest.raises(ValueError, match="payload_source must be original JSON text"):
        event_from_row(base)


def test_event_from_row_rejects_hash_mismatch_before_model_construction() -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": {"value": 1},
        "payload_source": '{"value":1}',
        "payload_jcs": canonical_bytes({"value": 1}),
        "payload_hash": "sha256:" + "0" * 64,
    }
    with pytest.raises(ValueError, match="payload_hash does not match canonical payload"):
        event_from_row(base)


def test_event_from_row_uses_source_to_preserve_binary64_number_lexeme() -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": {"value": 100000000000000000000000},
        "payload_source": '{"value":1e23}',
        "payload_jcs": canonical_bytes({"value": 1e23}),
        "payload_hash": digest({"value": 1e23}),
    }
    assert event_from_row(base).payload == {"value": 1e23}


@pytest.mark.parametrize(
    ("payload_source", "payload"),
    [
        ('{"a":1,"a":2}', {"a": 2}),
        ('{"a":1,"\\u0061":2}', {"a": 2}),
        ('{"outer":{"a":1,"a":2}}', {"outer": {"a": 2}}),
        ('{"😀":1,"\\ud83d\\ude00":2}', {"😀": 2}),
    ],
    ids=("plain", "escaped", "nested", "surrogate-pair"),
)
def test_event_from_row_rejects_duplicate_keys_with_otherwise_valid_jcs(
    payload_source: str, payload: dict[str, Any]
) -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": payload,
        "payload_source": payload_source,
        "payload_jcs": canonical_bytes(payload),
        "payload_hash": digest(payload),
    }
    with pytest.raises(ValueError, match="duplicate object key"):
        event_from_row(base)


@pytest.mark.parametrize(
    ("payload_source", "payload"),
    [
        ('{"a":1,"nested":{"a":2}}', {"a": 1, "nested": {"a": 2}}),
        ('{"é":1,"e\\u0301":2}', {"é": 1, "e\u0301": 2}),
    ],
    ids=("different-objects", "nfc-nfd"),
)
def test_event_from_row_allows_distinct_decoded_keys(
    payload_source: str, payload: dict[str, Any]
) -> None:
    base = {
        "domain": "skill",
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "aggregate_id": "aggregate-1",
        "aggregate_seq": 1,
        "event_id": "event-1",
        "event_type": "skill.created",
        "occurred_at": NOW,
        "schema_version": "1.0.0",
        "trace_id": "1" * 32,
        "payload": payload,
        "payload_source": payload_source,
        "payload_jcs": canonical_bytes(payload),
        "payload_hash": digest(payload),
    }
    assert event_from_row(base).payload == payload


def inbox_row(event: StoredEvent, **changes: Any) -> dict[str, Any]:
    values = {
        "event_id": event.event_id,
        "domain": event.aggregate.domain,
        "aggregate_id": event.aggregate.aggregate_id,
        "aggregate_seq": event.aggregate_seq,
        "event_type": event.event_type,
        "occurred_at": event.occurred_at,
        "schema_version": event.schema_version,
        "trace_id": event.trace_id,
        "payload_hash": event.payload_hash,
    }
    return values | changes


@pytest.mark.parametrize(
    "changes",
    [
        {"event_id": "other"},
        {"domain": "mcp"},
        {"aggregate_id": "other"},
        {"aggregate_seq": 2},
        {"event_type": "skill.deleted"},
        {"occurred_at": datetime(2027, 1, 1, tzinfo=UTC)},
        {"schema_version": "2.0.0"},
        {"trace_id": "2" * 32},
        {"payload_hash": "sha256:" + "0" * 64},
    ],
)
def test_inbox_requires_complete_identity(changes: dict[str, Any]) -> None:
    event = stored()
    assert not inbox_matches(inbox_row(event, **changes), event)
    assert inbox_matches(inbox_row(event), event)


def test_replay_sequence_check_distinguishes_retention_and_internal_gap() -> None:
    EventLogRepository._check_replay([stored(1), stored(2, event_id="event-2")], 0)
    EventLogRepository._check_replay([], 4)
    with pytest.raises(ResyncRequiredError, match="expected aggregate_seq=1"):
        EventLogRepository._check_replay([stored(2)], 0)
    with pytest.raises(ReplayIntegrityError, match="expected aggregate_seq=2"):
        EventLogRepository._check_replay([stored(1), stored(3)], 0)
