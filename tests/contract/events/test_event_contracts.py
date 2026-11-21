from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from ars.contracts.schema import ContractValidationError, validate_contract

ROOT = Path(__file__).resolve().parents[3]
DIGEST = "sha256:" + "abcdef0123456789" * 4


def load(name):
    return json.loads((ROOT / "contracts" / "events" / name).read_text())


def event():
    return {
        "event_id": "evt-1",
        "type": "knowledge.document.indexed",
        "domain": "knowledge",
        "aggregate_id": "dataset-1",
        "aggregate_seq": 7,
        "occurred_at": "2026-11-21T01:02:03.123Z",
        "schema_version": "1.0.0",
        "tenant_id": "tenant-a",
        "caller_id": "caller-a",
        "trace_id": "0123456789abcdef0123456789abcdef",
        "payload_hash": DIGEST,
        "extensions": {"com.example.audit": {"safe": True}},
    }


def consumer():
    value = event()
    value["schema_version"] = "ars-consumer-cursor/v1"
    value["event_schema_version"] = "1.2.0"
    value["consumer_id"] = "projection-a"
    value["authz_context_hash"] = DIGEST
    return value


def test_real_event_schemas_accept_metadata_and_consumer_cursor():
    validate_contract(event(), load("domain-event-metadata.schema.json"))
    validate_contract(consumer(), load("consumer-cursor.schema.json"))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("aggregate_seq", 0),
        ("aggregate_seq", True),
        ("aggregate_seq", 9007199254740992),
        ("payload_hash", "ABCDEF"),
        ("payload_hash", DIGEST + "\n"),
        ("trace_id", "0" * 32),
        ("type", "Knowledge.Indexed"),
        ("occurred_at", "2026-11-21 01:02:03Z"),
        ("domain", "identity"),
    ],
)
def test_event_rejects_invalid_order_digest_trace_and_type(field, value):
    instance = event()
    instance[field] = value
    with pytest.raises(ContractValidationError) as caught:
        validate_contract(instance, load("domain-event-metadata.schema.json"))
    assert caught.value.path == f"$.{field}"


def test_event_does_not_accept_domain_payload_or_unknown_core_members():
    value = event()
    value["payload"] = {"document": "must be separate"}
    with pytest.raises(ContractValidationError, match="additional property"):
        validate_contract(value, load("domain-event-metadata.schema.json"))


@pytest.mark.parametrize(
    "schema_name", ["domain-event-metadata.schema.json", "consumer-cursor.schema.json"]
)
def test_event_extensions_require_reverse_domain_names(schema_name):
    value = event() if schema_name.startswith("domain") else consumer()
    value["extensions"] = {"raw_provider_response": "denied"}
    with pytest.raises(ContractValidationError, match="pattern"):
        validate_contract(value, load(schema_name))


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": "1.0.0"},
        {"event_schema_version": "v1"},
        {"consumer_id": "bad consumer"},
        {"authz_context_hash": "not-a-digest"},
        {"global_sequence": 99},
    ],
)
def test_consumer_cursor_binds_identity_and_event_version_without_global_order(change):
    value = consumer()
    value.update(change)
    with pytest.raises(ContractValidationError):
        validate_contract(value, load("consumer-cursor.schema.json"))


def test_consumer_cursor_required_order_key():
    value = deepcopy(consumer())
    del value["aggregate_seq"]
    with pytest.raises(ContractValidationError, match="aggregate_seq"):
        validate_contract(value, load("consumer-cursor.schema.json"))
