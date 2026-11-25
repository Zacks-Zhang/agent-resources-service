from __future__ import annotations

import hashlib
from dataclasses import fields
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from ars.kernel.audit import AuditDigest, AuditEntry, AuditRecord, AuditRepository
from ars.kernel.audit.repository import FIELDS

NOW = datetime(2026, 1, 2, tzinfo=UTC)
HASH = "sha256:" + "a" * 64
DIGEST = AuditDigest(HASH)


def entry(**changes: Any) -> AuditEntry:
    values: dict[str, Any] = {
        "audit_id": "audit-1",
        "occurred_at": NOW,
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "principal_id": "principal-1",
        "domain": "skill",
        "action": "task.create",
        "outcome": "succeeded",
        "request_id": "request-1",
        "trace_id": "1" * 32,
        "request_hash": HASH,
        "resource_digest": DIGEST,
        "reason_code": "completed",
        "evidence_hash": HASH,
        "actor_digest": DIGEST,
        "user_digest": DIGEST,
        "client_digest": DIGEST,
        "agent_digest": DIGEST,
        "session_digest": DIGEST,
        "provider_revision": 3,
        "plugin_revision": 4,
        "manifest_revision": 5,
        "policy_revision": 6,
    }
    return AuditEntry(**(values | changes))


def record(**changes: Any) -> AuditRecord:
    values: dict[str, Any] = {
        field.name: getattr(entry(), field.name) for field in fields(AuditEntry)
    }
    values.update(
        task_id="task-1",
        task_revision=2,
        fencing_epoch=1,
        event_id="event-1",
        event_domain="skill",
        event_aggregate_id="task-1",
        event_aggregate_seq=1,
        source_revision=1,
    )
    return AuditRecord(**(values | changes))


def test_digest_is_one_way_and_validated() -> None:
    secret = "bearer:secret"
    derived = AuditDigest.from_text(secret)
    assert derived.value == "sha256:" + hashlib.sha256(secret.encode()).hexdigest()
    assert secret not in repr(derived)
    with pytest.raises(ValueError):
        AuditDigest("not-a-digest")
    with pytest.raises(ValueError):
        AuditDigest.from_text("")
    with pytest.raises(ValueError):
        AuditDigest.from_text(cast(str, 123))


def test_entry_has_no_unverified_correlation_or_free_text_references() -> None:
    value = entry()
    assert not hasattr(value, "details")
    names = {field.name for field in fields(value)}
    assert not names & {
        "task_id",
        "task_revision",
        "fencing_epoch",
        "event_id",
        "event_domain",
        "event_aggregate_id",
        "event_aggregate_seq",
        "source_revision",
    }
    values: dict[str, Any] = {field.name: getattr(value, field.name) for field in fields(value)}
    values["details"] = {"secret": "must-not-be-accepted"}
    with pytest.raises(TypeError):
        AuditEntry(**values)
    with pytest.raises(TypeError):
        entry(resource_ref="bearer:secret")
    with pytest.raises(TypeError):
        entry(source_revision=1)


@pytest.mark.parametrize(
    "field",
    (
        "resource_digest",
        "actor_digest",
        "user_digest",
        "client_digest",
        "agent_digest",
        "session_digest",
    ),
)
def test_entry_rejects_plain_text_digest_fields(field: str) -> None:
    with pytest.raises(TypeError, match="AuditDigest"):
        entry(**{field: "bearer:secret"})


def test_entry_requires_resource_digest() -> None:
    with pytest.raises(TypeError, match="resource_digest"):
        entry(resource_digest=None)


@pytest.mark.parametrize(
    "changes",
    [
        {"audit_id": "bad/id"},
        {"tenant_id": ""},
        {"caller_id": "bad caller"},
        {"principal_id": ""},
        {"request_id": "bad/request"},
        {"occurred_at": datetime(2026, 1, 2)},
        {"domain": "other"},
        {"outcome": "unknown"},
        {"action": "Bad Action"},
        {"reason_code": "Bad Reason"},
        {"request_hash": "not-a-hash"},
        {"evidence_hash": "not-a-hash"},
        {"trace_id": "0" * 32},
        {"trace_id": "g" * 32},
        {"provider_revision": -1},
        {"plugin_revision": True},
        {"manifest_revision": -1},
        {"policy_revision": -1},
    ],
)
def test_entry_rejects_invalid_controlled_fields(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        entry(**changes)


def test_entry_allows_absent_optional_digests_and_zero_revisions() -> None:
    value = entry(
        actor_digest=None,
        user_digest=None,
        client_digest=None,
        agent_digest=None,
        session_digest=None,
        provider_revision=0,
        plugin_revision=0,
        manifest_revision=0,
        policy_revision=0,
    )
    assert value.actor_digest is None
    assert value.user_digest is None
    assert value.client_digest is None
    assert value.agent_digest is None
    assert value.session_digest is None


@pytest.mark.parametrize(
    "changes",
    [
        {"fencing_epoch": None},
        {"task_id": "bad/task", "task_revision": 1, "fencing_epoch": 0},
        {"task_revision": 0},
        {"fencing_epoch": -1},
        {"event_aggregate_id": None},
        {"event_id": "bad/event", "event_domain": "skill"},
        {"event_aggregate_seq": 0},
        {"event_domain": "other"},
        {"source_revision": 0},
    ],
)
def test_record_rejects_false_or_incomplete_links(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        record(**changes)


def test_record_allows_unlinked_facts() -> None:
    value = record(
        task_id=None,
        task_revision=None,
        fencing_epoch=None,
        event_id=None,
        event_domain=None,
        event_aggregate_id=None,
        event_aggregate_seq=None,
        source_revision=None,
    )
    assert value.task_id is None
    assert value.event_id is None


def test_repository_round_trips_controlled_row() -> None:
    expected = record()
    row = {
        field: (
            value.value
            if isinstance((value := getattr(expected, field)), AuditDigest)
            else getattr(expected, field)
        )
        for field in FIELDS
    }
    assert AuditRepository._from_row(row) == expected


@pytest.mark.asyncio
async def test_repository_rejects_record_and_uncontrolled_entry_types() -> None:
    repository = AuditRepository(cast(AsyncSession, None))
    with pytest.raises(TypeError, match="AuditEntry"):
        await repository.append(record())
    with pytest.raises(TypeError, match="AuditEntry"):
        await repository.append(cast(AuditEntry, object()))
    with pytest.raises(TypeError, match="Task"):
        await repository.append(entry(), task=cast(Any, object()))
    with pytest.raises(TypeError, match="StoredEvent"):
        await repository.append(entry(), event=cast(Any, object()))


def test_repository_round_trips_absent_digests() -> None:
    expected = record(
        actor_digest=None,
        user_digest=None,
        client_digest=None,
        agent_digest=None,
        session_digest=None,
    )
    row = {
        field: (
            value.value
            if isinstance((value := getattr(expected, field)), AuditDigest)
            else getattr(expected, field)
        )
        for field in FIELDS
    }
    assert AuditRepository._from_row(row) == expected
