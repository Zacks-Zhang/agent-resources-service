from __future__ import annotations

from dataclasses import fields
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from ars.kernel.audit import AuditRecord, AuditRepository
from ars.kernel.audit.repository import FIELDS

NOW = datetime(2026, 1, 2, tzinfo=UTC)
HASH = "sha256:" + "a" * 64


def record(**changes: Any) -> AuditRecord:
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
        "resource_ref": "urn:ars:task:task-1",
        "reason_code": "completed",
        "evidence_hash": HASH,
        "actor_ref": "actor:agent-1",
        "user_ref": "user:user-1",
        "client_id": "client-1",
        "agent_id": "agent-1",
        "session_id": "session-1",
        "task_id": "task-1",
        "task_revision": 2,
        "fencing_epoch": 1,
        "event_id": "event-1",
        "event_domain": "skill",
        "event_aggregate_id": "task-1",
        "event_aggregate_seq": 1,
        "provider_revision": 3,
        "plugin_revision": 4,
        "manifest_revision": 5,
        "policy_revision": 6,
        "source_revision": 7,
    }
    return AuditRecord(**(values | changes))


def test_controlled_record_supports_task_and_event_correlation() -> None:
    value = record()
    assert value.task_id == "task-1"
    assert value.event_id == "event-1"
    assert not hasattr(value, "details")
    values: dict[str, Any] = {field.name: getattr(value, field.name) for field in fields(value)}
    values["details"] = {"secret": "must-not-be-accepted"}
    with pytest.raises(TypeError):
        AuditRecord(**values)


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
        {"resource_ref": "contains spaces"},
        {"request_hash": "not-a-hash"},
        {"evidence_hash": "not-a-hash"},
        {"trace_id": "0" * 32},
        {"trace_id": "g" * 32},
        {"actor_ref": "bad actor"},
        {"user_ref": "bad user"},
        {"client_id": "bad client"},
        {"agent_id": "bad agent"},
        {"session_id": "bad session"},
        {"fencing_epoch": None},
        {"task_id": "bad/task", "task_revision": 1, "fencing_epoch": 0},
        {"task_revision": 0},
        {"fencing_epoch": -1},
        {"event_aggregate_id": None},
        {"event_id": "bad/event", "event_domain": "skill"},
        {"event_aggregate_seq": 0},
        {"event_domain": "other"},
        {"provider_revision": -1},
        {"plugin_revision": True},
        {"manifest_revision": -1},
        {"policy_revision": -1},
        {"source_revision": -1},
    ],
)
def test_record_rejects_unsafe_or_incomplete_fields(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        record(**changes)


def test_record_allows_unlinked_and_zero_revision_facts() -> None:
    value = record(
        task_id=None,
        task_revision=None,
        fencing_epoch=None,
        event_id=None,
        event_domain=None,
        event_aggregate_id=None,
        event_aggregate_seq=None,
        provider_revision=0,
        plugin_revision=0,
        manifest_revision=0,
        policy_revision=0,
        source_revision=0,
    )
    assert value.task_id is None
    assert value.event_id is None


def test_record_allows_absent_optional_actor_references() -> None:
    value = record(
        actor_ref=None,
        user_ref=None,
        client_id=None,
        agent_id=None,
        session_id=None,
    )
    assert value.actor_ref is None
    assert value.user_ref is None
    assert value.client_id is None
    assert value.agent_id is None
    assert value.session_id is None


def test_repository_round_trips_controlled_row() -> None:
    expected = record()
    row = {field: getattr(expected, field) for field in FIELDS}
    assert AuditRepository._from_row(row) == expected


@pytest.mark.asyncio
async def test_repository_rejects_uncontrolled_record_type() -> None:
    repository = AuditRepository(cast(AsyncSession, None))
    with pytest.raises(TypeError, match="AuditRecord"):
        await repository.append(cast(AuditRecord, object()))
