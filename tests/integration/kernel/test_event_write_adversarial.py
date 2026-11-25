from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta

import asyncpg
import pytest
from integration.kernel.kernel_steps import aggregate_for, audit_for, event_draft, task_command
from integration.kernel.runtime import DATABASE, LOCAL_PASSWORD, CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.audit import AuditRepository
from ars.kernel.events import ConsumerRepository, EventLogRepository
from ars.kernel.events.consumer import consumer_parameters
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
            "event_type, occurred_at, schema_version, trace_id, payload_source, "
            "payload_jcs, payload_hash"
            ") VALUES ('model', :tenant, :caller, :aggregate, :sequence, :event_id, "
            ":event_type, now(), :schema_version, :trace_id, "
            ":payload_source, :payload_jcs, :payload_hash)"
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


@pytest.mark.asyncio
@pytest.mark.parametrize("seed_first_event", (False, True), ids=("empty-stream", "event-one"))
async def test_direct_head_and_event_100_roll_back_everything(
    session_factory, caller_scope, seed_first_event: bool
) -> None:
    aggregate = aggregate_for(caller_scope, f"head-100-{seed_first_event}")
    retained_seq = 0
    if seed_first_event:
        async with caller_transaction(session_factory, caller_scope) as session:
            retained = await EventLogRepository(session).append(
                event_draft(aggregate, "retained-event-one")
            )
            retained_seq = retained.aggregate_seq

    with pytest.raises(DBAPIError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(
                text(
                    "INSERT INTO kernel_events.aggregate_heads ("
                    "domain, tenant_id, caller_id, aggregate_id, last_event_seq"
                    ") VALUES (:domain, :tenant, :caller, :aggregate, 100) "
                    "ON CONFLICT (domain, tenant_id, caller_id, aggregate_id) "
                    "DO UPDATE SET last_event_seq = 100"
                ),
                {
                    "domain": aggregate.domain,
                    "tenant": aggregate.tenant_id,
                    "caller": aggregate.caller_id,
                    "aggregate": aggregate.aggregate_id,
                },
            )
            await _insert_event(session, aggregate, 100, "head-100-event")
            await session.execute(
                text(
                    "INSERT INTO kernel_events.outbox_publications ("
                    "domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id"
                    ") VALUES ('model', :tenant, :caller, :aggregate, 100, 'head-100-event')"
                ),
                {
                    "tenant": aggregate.tenant_id,
                    "caller": aggregate.caller_id,
                    "aggregate": aggregate.aggregate_id,
                },
            )
            await session.execute(
                text(
                    "INSERT INTO kernel_audit.audit_records ("
                    "audit_id, occurred_at, tenant_id, caller_id, principal_id, domain, "
                    "action, outcome, request_id, trace_id, request_hash, resource_digest, "
                    "reason_code, evidence_hash, event_id, event_domain, "
                    "event_aggregate_id, event_aggregate_seq, source_revision"
                    ") VALUES ("
                    "'audit-head-100', now(), :tenant, :caller, 'principal-test', 'model', "
                    "'task.create', 'succeeded', 'request-test', :trace, :hash, :hash, "
                    "'completed', :hash, 'head-100-event', 'model', :aggregate, 100, 100)"
                ),
                {
                    "tenant": aggregate.tenant_id,
                    "caller": aggregate.caller_id,
                    "aggregate": aggregate.aggregate_id,
                    "trace": "1" * 32,
                    "hash": "sha256:" + "a" * 64,
                },
            )

    async with caller_transaction(session_factory, caller_scope) as session:
        head = await EventLogRepository(session).head(aggregate)
        assert head is None if retained_seq == 0 else head is not None
        if head is not None:
            assert head[0] == retained_seq
        events = await EventLogRepository(session).replay(aggregate)
        assert [event.aggregate_seq for event in events] == list(range(1, retained_seq + 1))
        count = await session.scalar(
            text(
                "SELECT count(*) FROM kernel_events.domain_events WHERE event_id = 'head-100-event'"
            )
        )
        assert count == 0
        outbox = await session.scalar(
            text(
                "SELECT count(*) FROM kernel_events.outbox_publications "
                "WHERE event_id = 'head-100-event'"
            )
        )
        audits = await session.scalar(
            text(
                "SELECT count(*) FROM kernel_audit.audit_records WHERE event_id = 'head-100-event'"
            )
        )
        assert outbox == audits == 0


@pytest.mark.asyncio
async def test_two_connections_append_sequences_one_and_two(session_factory, caller_scope) -> None:
    aggregate = aggregate_for(caller_scope, "concurrent-append")

    async def append(event_id: str) -> int:
        async with caller_transaction(session_factory, caller_scope) as session:
            event = await EventLogRepository(session).append(event_draft(aggregate, event_id))
            return event.aggregate_seq

    sequences = await asyncio.gather(append("concurrent-event-a"), append("concurrent-event-b"))
    assert sorted(sequences) == [1, 2]
    async with caller_transaction(session_factory, caller_scope) as session:
        events = await EventLogRepository(session).replay(aggregate)
        assert [event.aggregate_seq for event in events] == [1, 2]
        assert {event.event_id for event in events} == {
            "concurrent-event-a",
            "concurrent-event-b",
        }
        outbox = await session.scalar(
            text(
                "SELECT count(*) FROM kernel_events.outbox_publications "
                "WHERE aggregate_id = :aggregate_id"
            ),
            {"aggregate_id": aggregate.aggregate_id},
        )
        assert outbox == len(sequences)


async def _insert_inbox(session, event, consumer: str, **changes) -> None:
    parameters = consumer_parameters(consumer, event.aggregate) | {
        "aggregate_seq": event.aggregate_seq,
        "event_id": event.event_id,
        "event_type": event.event_type,
        "occurred_at": event.occurred_at,
        "schema_version": event.schema_version,
        "trace_id": event.trace_id,
        "payload_hash": event.payload_hash,
    }
    parameters.update(changes)
    columns = ", ".join(parameters)
    values = ", ".join(f":{name}" for name in parameters)
    await session.execute(
        text(f"INSERT INTO kernel_events.consumer_inbox ({columns}) VALUES ({values})"),
        parameters,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    (
        {"domain": "skill"},
        {"aggregate_id": "other-aggregate"},
        {"aggregate_seq": 2},
        {"event_type": "resource.deleted"},
        {"occurred_at": "2000-01-01T00:00:00Z"},
        {"schema_version": "2.0.0"},
        {"trace_id": "f" * 32},
        {"payload_hash": "sha256:" + "0" * 64},
        {"event_id": "nonexistent-event"},
    ),
    ids=(
        "domain",
        "aggregate",
        "sequence",
        "event-type",
        "occurred-at",
        "schema-version",
        "trace-id",
        "payload-hash",
        "missing-event",
    ),
)
async def test_direct_inbox_insert_must_match_source_event(
    session_factory, caller_scope, change: dict
) -> None:
    aggregate, _, event, _ = await _seed(session_factory, caller_scope)
    consumer = f"tampered-{uuid.uuid4().hex}"
    if "occurred_at" in change:
        change["occurred_at"] = event.occurred_at + timedelta(seconds=1)

    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            parameters = consumer_parameters(consumer, aggregate)
            await session.execute(
                text(
                    "INSERT INTO kernel_events.consumer_cursors ("
                    "consumer_name, domain, tenant_id, caller_id, aggregate_id, last_applied_seq"
                    ") VALUES ("
                    ":consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id, 1)"
                ),
                parameters,
            )
            await session.execute(
                text(
                    "INSERT INTO kernel_events.consumer_conflicts ("
                    "consumer_name, domain, tenant_id, caller_id, aggregate_id, "
                    "expected_seq, observed_seq, event_id, payload_hash, reason_code"
                    ") VALUES ("
                    ":consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id, "
                    "1, 1, :event_id, :payload_hash, 'event_identity_mismatch')"
                ),
                parameters | {"event_id": event.event_id, "payload_hash": event.payload_hash},
            )
            await _insert_inbox(session, event, consumer, **change)
    assert getattr(error_info.value.orig, "sqlstate", None) == "A0005", str(error_info.value)

    async with caller_transaction(session_factory, caller_scope) as session:
        for table in ("consumer_inbox", "consumer_conflicts", "consumer_cursors"):
            count = await session.scalar(
                text(
                    f"SELECT count(*) FROM kernel_events.{table} "
                    "WHERE consumer_name = :consumer_name"
                ),
                {"consumer_name": consumer},
            )
            assert count == 0


@pytest.mark.asyncio
async def test_cross_caller_inbox_reference_is_rejected(session_factory, caller_scope) -> None:
    _, _, event, _ = await _seed(session_factory, caller_scope)
    other = CallerScope(caller_scope.tenant_id, "other-caller")
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, other) as session:
            await _insert_inbox(session, event, "cross-caller", caller_id=other.caller_id)
    assert getattr(error_info.value.orig, "sqlstate", None) == "A0005"

    async with caller_transaction(session_factory, other) as session:
        for table in ("consumer_inbox", "consumer_conflicts", "consumer_cursors"):
            count = await session.scalar(text(f"SELECT count(*) FROM kernel_events.{table}"))
            assert count == 0


@pytest.mark.asyncio
async def test_valid_direct_inbox_and_duplicate_delivery_remain_valid(
    session_factory, caller_scope
) -> None:
    aggregate, _, event, _ = await _seed(session_factory, caller_scope)
    consumer = "direct-sql-inbox"
    async with caller_transaction(session_factory, caller_scope) as session:
        parameters = consumer_parameters(consumer, aggregate)
        await session.execute(
            text(
                "INSERT INTO kernel_events.consumer_cursors ("
                "consumer_name, domain, tenant_id, caller_id, aggregate_id, last_applied_seq"
                ") VALUES ("
                ":consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id, 1)"
            ),
            parameters,
        )
        await _insert_inbox(session, event, consumer)

    async def unexpected_apply(*_args) -> None:
        raise AssertionError("duplicate delivery must not execute the projection")

    async with caller_transaction(session_factory, caller_scope) as session:
        first = await ConsumerRepository(session, consumer).deliver(event, unexpected_apply)
        second = await ConsumerRepository(session, consumer).deliver(event, unexpected_apply)
        assert first.status.value == "duplicate"
        assert second.status.value == "duplicate"
        assert first.last_applied_seq == second.last_applied_seq == event.aggregate_seq


@pytest.mark.asyncio
async def test_cross_source_attack_rolls_back_every_event_consumer_table(
    session_factory, caller_scope
) -> None:
    aggregate, _, event, _ = await _seed(session_factory, caller_scope)
    consumer = "rollback-guard"
    tables = (
        "kernel_events.aggregate_heads",
        "kernel_events.domain_events",
        "kernel_events.outbox_publications",
        "kernel_events.consumer_cursors",
        "kernel_events.consumer_inbox",
        "kernel_events.consumer_gaps",
        "kernel_events.consumer_conflicts",
        "kernel_audit.audit_records",
    )

    async def counts(session) -> dict[str, int]:
        return {
            table: await session.scalar(text(f"SELECT count(*) FROM {table}")) for table in tables
        }

    async def apply(_session, _event) -> None:
        return None

    async with caller_transaction(session_factory, caller_scope) as session:
        delivered = await ConsumerRepository(session, consumer).deliver(event, apply)
        assert delivered.status.value == "applied"
        before = await counts(session)

    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            parameters = consumer_parameters(consumer, aggregate)
            attack_hash = digest({"value": "\\u0000"})
            await session.execute(
                text(
                    "INSERT INTO kernel_events.consumer_gaps ("
                    "consumer_name, domain, tenant_id, caller_id, aggregate_id, "
                    "expected_seq, observed_seq, event_id, payload_hash"
                    ") VALUES ("
                    ":consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id, "
                    "2, 3, 'cross-source-attack', :payload_hash)"
                ),
                parameters | {"payload_hash": attack_hash},
            )
            await session.execute(
                text(
                    "INSERT INTO kernel_events.consumer_conflicts ("
                    "consumer_name, domain, tenant_id, caller_id, aggregate_id, "
                    "expected_seq, observed_seq, event_id, payload_hash, reason_code"
                    ") VALUES ("
                    ":consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id, "
                    "1, 2, 'cross-source-attack', :payload_hash, 'event_identity_mismatch')"
                ),
                parameters | {"payload_hash": attack_hash},
            )
            await _write_event(
                session_factory,
                caller_scope,
                aggregate,
                2,
                "cross-source-attack",
                payload_text=r'{"value":"\u0000"}',
                payload_jcs=b'{"value":"\\\\u0000"}',
                payload_hash=attack_hash,
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"

    async with caller_transaction(session_factory, caller_scope) as session:
        assert await counts(session) == before
        replayed = await EventLogRepository(session).replay(aggregate)
        assert [item.event_id for item in replayed] == [event.event_id]
        audits = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event.event_id
        )
        assert len(audits) == 1


LOCK_SECOND_SEQUENCE = 2
LOCK_THIRD_SEQUENCE = 3


@dataclass(frozen=True)
class LockVector:
    source: str
    jcs: bytes
    digest: str


def _lock_vector(payload: dict) -> LockVector:
    return LockVector(
        source=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        jcs=canonical_bytes(payload),
        digest=digest(payload),
    )


async def _lock_connection(kernel_postgres, aggregate, user: str = "kernel_app"):
    connection = await asyncpg.connect(
        user=user,
        password=LOCAL_PASSWORD,
        database=DATABASE,
        host="127.0.0.1",
        port=kernel_postgres.port,
    )
    if user == "kernel_app":
        await connection.execute(
            "SELECT set_config('app.tenant_id', $1, false)", aggregate.tenant_id
        )
        await connection.execute(
            "SELECT set_config('app.caller_id', $1, false)", aggregate.caller_id
        )
    return connection


async def _insert_lock_event(connection, aggregate, sequence, event_id, vector: LockVector) -> None:
    parameters = (
        aggregate.domain,
        aggregate.tenant_id,
        aggregate.caller_id,
        aggregate.aggregate_id,
        sequence,
        event_id,
        uuid.uuid4().hex,
        vector.source,
        vector.jcs,
        vector.digest,
    )
    await connection.execute(
        "INSERT INTO kernel_events.domain_events ("
        "domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, "
        "event_type, occurred_at, schema_version, trace_id, "
        "payload_source, payload_jcs, payload_hash) VALUES ("
        "$1, $2, $3, $4, $5, $6, 'resource.changed', now(), '1.0.0', $7, $8, $9, $10)",
        *parameters,
    )
    await connection.execute(
        "INSERT INTO kernel_events.outbox_publications ("
        "domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id) "
        "VALUES ($1, $2, $3, $4, $5, $6)",
        *parameters[:6],
    )


async def _observe_transaction_lock(observer, locked, observed, second_pid) -> dict:
    await locked.wait()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        row = await observer.fetchrow(
            "SELECT pid, wait_event_type, wait_event, state FROM pg_stat_activity "
            "WHERE pid = $1 AND wait_event_type = 'Lock' AND wait_event = 'transactionid'",
            second_pid,
        )
        if row is not None:
            observed.set()
            evidence = dict(row)
            print(f"LOCK_WAIT_OBSERVED={evidence}")
            return evidence
        await asyncio.sleep(0.01)
    raise TimeoutError("second writer never appeared in Lock/transactionid")


async def _assert_lock_rows(first, aggregate, large: LockVector, tail: LockVector) -> None:
    head = await first.fetchval(
        "SELECT last_event_seq FROM kernel_events.aggregate_heads "
        "WHERE domain = $1 AND tenant_id = $2 AND caller_id = $3 AND aggregate_id = $4",
        aggregate.domain,
        aggregate.tenant_id,
        aggregate.caller_id,
        aggregate.aggregate_id,
    )
    assert head == LOCK_THIRD_SEQUENCE
    rows = await first.fetch(
        "SELECT aggregate_seq, payload_source, payload_jcs, payload_hash "
        "FROM kernel_events.domain_events ORDER BY aggregate_seq"
    )
    assert [row["aggregate_seq"] for row in rows] == [1, 2, 3]
    assert rows[1]["payload_source"] == large.source
    assert rows[1]["payload_jcs"] == large.jcs
    assert rows[1]["payload_hash"] == large.digest
    assert rows[2]["payload_source"] == tail.source
    assert rows[2]["payload_jcs"] == tail.jcs
    outbox = await first.fetchval("SELECT count(*) FROM kernel_events.outbox_publications")
    assert outbox == LOCK_THIRD_SEQUENCE


@pytest.mark.asyncio
async def test_large_event_head_lock_competition_preserves_sequence_and_hash(
    kernel_postgres, session_factory, caller_scope
) -> None:
    aggregate = aggregate_for(caller_scope, "large-lock-competition")
    large_payload = {"message": "x" * 1_000_000}
    large = _lock_vector(large_payload)
    tail = _lock_vector({"tail": True})

    async with caller_transaction(session_factory, caller_scope) as session:
        first_event = await EventLogRepository(session).append(
            event_draft(aggregate, "lock-event-1", {"tail": True})
        )
        assert first_event.aggregate_seq == 1

    first = await _lock_connection(kernel_postgres, aggregate)
    second = await _lock_connection(kernel_postgres, aggregate)
    observer = await _lock_connection(kernel_postgres, aggregate, "ars_admin")
    locked = asyncio.Event()
    observed = asyncio.Event()
    second_pid = await second.fetchval("SELECT pg_backend_pid()")

    async def write_large_event() -> None:
        async with first.transaction():
            updated = await first.execute(
                "UPDATE kernel_events.aggregate_heads SET last_event_seq = 2 "
                "WHERE domain = $1 AND tenant_id = $2 AND caller_id = $3 "
                "AND aggregate_id = $4 AND last_event_seq = 1",
                aggregate.domain,
                aggregate.tenant_id,
                aggregate.caller_id,
                aggregate.aggregate_id,
            )
            assert updated == "UPDATE 1"
            locked.set()
            await asyncio.wait_for(observed.wait(), timeout=10)
            await _insert_lock_event(first, aggregate, 2, "lock-event-2", large)

    async def write_tail_event() -> None:
        await locked.wait()
        async with second.transaction():
            head = await second.fetchval(
                "SELECT last_event_seq FROM kernel_events.aggregate_heads "
                "WHERE domain = $1 AND tenant_id = $2 AND caller_id = $3 "
                "AND aggregate_id = $4 FOR UPDATE",
                aggregate.domain,
                aggregate.tenant_id,
                aggregate.caller_id,
                aggregate.aggregate_id,
            )
            assert head == LOCK_SECOND_SEQUENCE
            updated = await second.execute(
                "UPDATE kernel_events.aggregate_heads SET last_event_seq = 3 "
                "WHERE domain = $1 AND tenant_id = $2 AND caller_id = $3 "
                "AND aggregate_id = $4 AND last_event_seq = 2",
                aggregate.domain,
                aggregate.tenant_id,
                aggregate.caller_id,
                aggregate.aggregate_id,
            )
            assert updated == "UPDATE 1"
            await _insert_lock_event(second, aggregate, 3, "lock-event-3", tail)

    try:
        _, _, wait_evidence = await asyncio.wait_for(
            asyncio.gather(
                write_large_event(),
                write_tail_event(),
                _observe_transaction_lock(observer, locked, observed, second_pid),
            ),
            timeout=15,
        )
        assert wait_evidence["wait_event_type"] == "Lock"
        assert wait_evidence["wait_event"] == "transactionid"
        await _assert_lock_rows(first, aggregate, large, tail)
    finally:
        await first.close()
        await second.close()
        await observer.close()

    async with caller_transaction(session_factory, caller_scope) as session:
        replayed = await EventLogRepository(session).replay(aggregate)
        assert [event.aggregate_seq for event in replayed] == [1, 2, 3]
        assert replayed[1].payload_hash == large.digest
        assert replayed[2].payload_hash == tail.digest
