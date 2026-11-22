from __future__ import annotations

import uuid

import pytest
from integration.kernel.kernel_steps import aggregate_for, audit_for, event_draft, task_command
from integration.kernel.runtime import caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.kernel.audit import AuditRepository
from ars.kernel.events import EventLogRepository
from ars.kernel.events.models import digest
from ars.kernel.tasks import TaskRepository


async def _seed(factory, scope):
    aggregate = aggregate_for(scope)
    async with caller_transaction(factory, scope) as session:
        task = await TaskRepository(session).create(task_command(scope))
        event = await EventLogRepository(session).append(
            event_draft(aggregate, "valid-source-event")
        )
        await AuditRepository(session).append(audit_for(scope, task, event), task=task, event=event)
        result = await session.execute(
            text("SELECT * FROM kernel_audit.audit_records WHERE event_id = 'valid-source-event'")
        )
        audit = dict(result.mappings().one())
    return aggregate, task, event, audit


async def _insert_event(
    session,
    aggregate,
    sequence: int,
    event_id: str,
    **changes,
) -> None:
    event_type = changes.get("event_type", "resource.changed")
    schema_version = changes.get("schema_version", "1.0.0")
    trace_id = changes.get("trace_id")
    payload_text = changes.get("payload_text", '{"value":1}')
    payload_jcs = changes.get("payload_jcs")
    payload_hash = changes.get("payload_hash")
    await session.execute(
        text(
            "INSERT INTO kernel_events.domain_events ("
            "domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, "
            "event_type, occurred_at, schema_version, trace_id, payload, payload_source, "
            "payload_jcs, payload_hash"
            ") VALUES ('model', :tenant, :caller, :aggregate, :sequence, :event_id, "
            ":event_type, now(), :schema_version, :trace_id, "
            "CAST(:payload AS jsonb), :payload_source, :payload_jcs, :payload_hash)"
        ),
        {
            "tenant": aggregate.tenant_id,
            "caller": aggregate.caller_id,
            "aggregate": aggregate.aggregate_id,
            "sequence": sequence,
            "event_id": event_id,
            "event_type": event_type,
            "schema_version": schema_version,
            "trace_id": trace_id or "1" * 32,
            "payload": payload_text,
            "payload_source": payload_text,
            "payload_jcs": payload_text.encode() if payload_jcs is None else payload_jcs,
            "payload_hash": payload_hash or digest({"value": 1}),
        },
    )


async def _write_event(
    factory,
    scope,
    aggregate,
    sequence: int,
    event_id: str,
    **changes,
) -> None:
    async with caller_transaction(factory, scope) as session:
        await _advance_head_and_insert(session, aggregate, sequence, event_id, **changes)


async def _advance_head_and_insert(
    session, aggregate, sequence: int, event_id: str, **changes
) -> None:
    result = await session.execute(
        text(
            "UPDATE kernel_events.aggregate_heads SET last_event_seq = :sequence "
            "WHERE domain = :domain AND tenant_id = :tenant AND caller_id = :caller "
            "AND aggregate_id = :aggregate AND last_event_seq = :previous"
        ),
        {
            "domain": aggregate.domain,
            "tenant": aggregate.tenant_id,
            "caller": aggregate.caller_id,
            "aggregate": aggregate.aggregate_id,
            "sequence": sequence,
            "previous": sequence - 1,
        },
    )
    if result.rowcount != 1:
        raise RuntimeError("aggregate head CAS failed")
    await _insert_event(session, aggregate, sequence, event_id, **changes)


async def _write_correlated_audit(
    factory, scope, valid: dict, event_id: str, sequence: int
) -> None:
    record = valid | {
        "audit_id": f"audit-{event_id}",
        "event_id": event_id,
        "event_aggregate_seq": sequence,
        "source_revision": sequence,
    }
    columns = ", ".join(record)
    values = ", ".join(f":{name}" for name in record)
    async with caller_transaction(factory, scope) as session:
        await session.execute(
            text(f"INSERT INTO kernel_audit.audit_records ({columns}) VALUES ({values})"),
            record,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    (
        {"event_type": "Bad Type"},
        {"schema_version": "v1"},
        {"trace_id": "0" * 32},
        {"payload_hash": "sha256:" + "0" * 64},
    ),
    ids=("event-type", "schema-version", "zero-trace", "payload-digest"),
)
async def test_invalid_event_cannot_commit_or_gain_audit_history(
    session_factory, caller_scope, changes: dict[str, str]
) -> None:
    aggregate, _, valid_event, valid_audit = await _seed(session_factory, caller_scope)
    event_id = f"invalid-{uuid.uuid4().hex}"
    sequence = valid_event.aggregate_seq + 1
    event_error = None
    try:
        await _write_event(
            session_factory,
            caller_scope,
            aggregate,
            sequence,
            event_id,
            **changes,
        )
    except DBAPIError as caught:
        event_error = caught
    audit_error = None
    try:
        await _write_correlated_audit(
            session_factory, caller_scope, valid_audit, event_id, sequence
        )
    except DBAPIError as caught:
        audit_error = caught

    replay_error = None
    associated = []
    async with caller_transaction(session_factory, caller_scope) as session:
        try:
            await EventLogRepository(session).replay(aggregate)
        except ValueError as caught:
            replay_error = caught
        associated = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event_id
        )
    assert (
        event_error is not None,
        audit_error is not None,
        replay_error,
        len(associated),
    ) == (True, True, None, 0)

    async with caller_transaction(session_factory, caller_scope) as session:
        replayed = await EventLogRepository(session).replay(aggregate)
        retained = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, valid_event.event_id
        )
        assert [item.payload_hash for item in replayed] == [valid_event.payload_hash]
        assert len(retained) == 1
        assert retained[0].event_id == valid_event.event_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload_text", "expected"),
    (
        ('{ "a": 1, "b": [ 2, true ] }', {"a": 1, "b": [2, True]}),
        ('{"b":[2,true],"a":1}', {"a": 1, "b": [2, True]}),
        ('{"value":1e0}', {"value": 1}),
    ),
    ids=("structural-whitespace", "wrong-key-order", "numeric-lexeme"),
)
async def test_noncanonical_payload_text_is_rejected(
    session_factory, caller_scope, payload_text: str, expected: dict
) -> None:
    aggregate, _, valid_event, valid_audit = await _seed(session_factory, caller_scope)
    event_id = f"noncanonical-{uuid.uuid4().hex}"
    event_error = None
    try:
        await _write_event(
            session_factory,
            caller_scope,
            aggregate,
            valid_event.aggregate_seq + 1,
            event_id,
            payload_text=payload_text,
            payload_hash=digest(expected),
        )
    except DBAPIError as caught:
        event_error = caught
    audit_error = None
    try:
        await _write_correlated_audit(
            session_factory,
            caller_scope,
            valid_audit,
            event_id,
            valid_event.aggregate_seq + 1,
        )
    except DBAPIError as caught:
        audit_error = caught

    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(
            text("SELECT count(*) FROM kernel_events.domain_events WHERE event_id = :event_id"),
            {"event_id": event_id},
        )
        assert event_error is not None
        assert audit_error is not None
        assert count.scalar_one() == 0


@pytest.mark.asyncio
async def test_raw_event_without_aggregate_head_is_rejected(session_factory, caller_scope) -> None:
    aggregate = aggregate_for(caller_scope, "missing-head")
    with pytest.raises(DBAPIError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(session, aggregate, 1, "missing-head-event")
    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(text("SELECT count(*) FROM kernel_events.domain_events"))
        assert count.scalar_one() == 0


@pytest.mark.asyncio
async def test_writer_sequence_gap_rolls_back_head_and_event(session_factory, caller_scope) -> None:
    aggregate, _, valid_event, _ = await _seed(session_factory, caller_scope)
    with pytest.raises(RuntimeError, match="aggregate head CAS failed"):
        await _write_event(
            session_factory,
            caller_scope,
            aggregate,
            valid_event.aggregate_seq + 2,
            "sequence-gap-event",
        )
    async with caller_transaction(session_factory, caller_scope) as session:
        head = await EventLogRepository(session).head(aggregate)
        count = await session.execute(
            text(
                "SELECT count(*) FROM kernel_events.domain_events "
                "WHERE event_id = 'sequence-gap-event'"
            )
        )
        assert head is not None
        assert head[0] == valid_event.aggregate_seq
        assert count.scalar_one() == 0
