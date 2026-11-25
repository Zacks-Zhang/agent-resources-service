from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from integration.kernel.kernel_steps import (
    DIGEST,
    aggregate_for,
    audit_for,
    ensure_projection,
    event_draft,
    projection_count,
    projection_for,
    task_command,
)
from integration.kernel.runtime import caller_transaction
from integration.kernel.test_event_write_adversarial import (
    _advance_head_and_insert,
    _seed,
    _write_correlated_audit,
    _write_event,
)
from pytest_bdd import given, scenario, then, when
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.audit import AuditRepository
from ars.kernel.events import ConsumerRepository, DeliveryStatus, EventLogRepository
from ars.kernel.events.models import digest
from ars.kernel.tasks import (
    AttemptState,
    Resolution,
    StaleLeaseError,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)

FEATURE = str(
    Path(__file__).resolve().parents[3] / "features" / "kernel" / "task_event_audit.feature"
)
NUMBER_VECTOR_INDEX = 2


@asynccontextmanager
async def _runtime_session(runtime, scope):
    engine = create_async_engine(runtime.application_url, poolclass=NullPool)
    try:
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with caller_transaction(factory, scope) as session:
            yield session
    finally:
        await engine.dispose()


async def _capture_error(operation) -> DBAPIError | None:
    try:
        await operation
    except DBAPIError as error:
        return error
    return None


@pytest.fixture
def bdd_state() -> dict:
    return {}


@scenario(FEATURE, "A replaced worker cannot write with a stale lease")
def test_stale_lease_feature() -> None:
    pass


@scenario(FEATURE, "An uncertain external attempt is reconciled instead of replayed")
def test_uncertain_attempt_feature() -> None:
    pass


@scenario(FEATURE, "A consumer repairs a gap before applying events")
def test_gap_replay_feature() -> None:
    pass


@scenario(FEATURE, "Task and event records commit atomically with local audit")
def test_atomic_audit_feature() -> None:
    pass


@given("a queued task and two workers sharing PostgreSQL")
def queued_task(kernel_postgres, caller_scope, bdd_state) -> None:
    async def create():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            return await TaskRepository(session).create(task_command(caller_scope))

    bdd_state["task"] = asyncio.run(create())


@when("the first worker loses its lease and the second worker acquires the task")
def replace_worker(kernel_postgres, caller_scope, bdd_state) -> None:
    async def acquire():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            repository = TaskRepository(session)
            first = await repository.acquire(bdd_state["task"].key, "worker-a", 1)
            assert first is not None
            bdd_state["stale"] = first.current_lease()
        await asyncio.sleep(1.1)
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            current = await TaskRepository(session).acquire(bdd_state["task"].key, "worker-b", 30)
            assert current is not None
            bdd_state["current"] = current.current_lease()

    asyncio.run(acquire())


@then("every stale first-worker write is fenced")
def assert_stale_writes(kernel_postgres, caller_scope, bdd_state) -> None:
    async def call(operation: str) -> None:
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            repository = TaskRepository(session)
            lease = bdd_state["stale"]
            if operation == "renew":
                await repository.renew(lease)
            elif operation == "prepare":
                await repository.prepare_attempt(lease)
            elif operation == "authorize":
                await repository.authorize_send(lease)
            else:
                await repository.complete(
                    lease,
                    TaskOutcome(
                        status=TaskStatus.SUCCEEDED,
                        result_ref="result://stale",
                        result_digest=DIGEST,
                    ),
                )

    for operation in ("renew", "prepare", "authorize", "complete"):
        with pytest.raises(StaleLeaseError):
            asyncio.run(call(operation))


@then("only the second worker can complete the task")
def complete_with_second_worker(kernel_postgres, caller_scope, bdd_state) -> None:
    async def complete():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            return await TaskRepository(session).complete(
                bdd_state["current"],
                TaskOutcome(
                    status=TaskStatus.SUCCEEDED,
                    result_ref="result://current",
                    result_digest=DIGEST,
                ),
            )

    completed = asyncio.run(complete())
    assert completed.status is TaskStatus.SUCCEEDED
    assert completed.lease_owner == "worker-b"


@given("a worker has committed authorization to send an external attempt")
def authorized_attempt(kernel_postgres, caller_scope, bdd_state) -> None:
    async def authorize():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            repository = TaskRepository(session)
            task = await repository.create(task_command(caller_scope))
            acquired = await repository.acquire(task.key, "worker-a", 1)
            assert acquired is not None
            lease = acquired.current_lease()
            await repository.prepare_attempt(lease)
            await repository.authorize_send(lease)
            return task

    bdd_state["task"] = asyncio.run(authorize())


@when("the worker disappears before recording the outcome")
def recover_disappeared_worker(kernel_postgres, caller_scope, bdd_state) -> None:
    async def recover():
        await asyncio.sleep(1.1)
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            repository = TaskRepository(session)
            acquired = await repository.acquire(bdd_state["task"].key, "worker-b", 30)
            assert acquired is not None
            lease = acquired.current_lease()
            recovered = await repository.recover_attempt(lease)
            return lease, recovered

    bdd_state["successor"], bdd_state["recovered"] = asyncio.run(recover())


@then("a successor records outcome_unknown without authorizing another send")
def assert_unknown_without_resend(kernel_postgres, caller_scope, bdd_state) -> None:
    assert bdd_state["recovered"].state is AttemptState.OUTCOME_UNKNOWN

    async def inspect():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            task = await TaskRepository(session).get(bdd_state["task"].key)
            attempts = await session.execute(
                text("SELECT count(*) FROM kernel_tasks.task_attempts")
            )
            return task, attempts.scalar_one()

    task, attempts = asyncio.run(inspect())
    assert task.status is TaskStatus.OUTCOME_UNKNOWN
    assert attempts == 1

    async def resend() -> None:
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            await TaskRepository(session).authorize_send(bdd_state["successor"])

    with pytest.raises(StaleLeaseError):
        asyncio.run(resend())


@then("reconciliation appends independent resolution evidence")
def resolve_uncertain_attempt(kernel_postgres, caller_scope, bdd_state) -> None:
    async def resolve():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            return await TaskRepository(session).resolve_unknown(
                bdd_state["task"].key,
                Resolution(TaskStatus.SUCCEEDED, DIGEST, "provider-request-evidence"),
            )

    resolved = asyncio.run(resolve())
    assert resolved.status is TaskStatus.OUTCOME_UNKNOWN
    assert resolved.resolution_outcome is TaskStatus.SUCCEEDED
    assert resolved.resolution_provider_request_id == "provider-request-evidence"


@given("a durable aggregate with consecutive events 1 and 2")
def durable_events(kernel_postgres, caller_scope, bdd_state) -> None:
    async def append():
        await ensure_projection(kernel_postgres)
        aggregate = aggregate_for(caller_scope)
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            repository = EventLogRepository(session)
            events = [
                await repository.append(event_draft(aggregate, "event-1")),
                await repository.append(event_draft(aggregate, "event-2")),
            ]
        return aggregate, events

    bdd_state["aggregate"], bdd_state["events"] = asyncio.run(append())
    bdd_state["consumer"] = "gherkin-consumer"


@when("event 2 is delivered before event 1")
def deliver_second_first(kernel_postgres, caller_scope, bdd_state) -> None:
    async def deliver():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            return await ConsumerRepository(session, bdd_state["consumer"]).deliver(
                bdd_state["events"][1], projection_for(bdd_state["consumer"])
            )

    assert asyncio.run(deliver()).status is DeliveryStatus.GAP


@then("the consumer persists a gap without applying event 2")
def assert_persisted_gap(kernel_postgres, caller_scope, bdd_state) -> None:
    async def inspect():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            repository = ConsumerRepository(session, bdd_state["consumer"])
            return (
                await repository.pending_gap(bdd_state["aggregate"]),
                await repository.cursor_seq(bdd_state["aggregate"]),
                await projection_count(session, bdd_state["consumer"]),
            )

    assert asyncio.run(inspect()) == (2, 0, 0)


@when("replay returns events 1 and 2")
def replay_events(kernel_postgres, caller_scope, bdd_state) -> None:
    async def replay():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            events = await EventLogRepository(session).replay(bdd_state["aggregate"])
            return await ConsumerRepository(session, bdd_state["consumer"]).recover(
                events, projection_for(bdd_state["consumer"])
            )

    results = asyncio.run(replay())
    assert [result.status for result in results] == [
        DeliveryStatus.APPLIED,
        DeliveryStatus.APPLIED,
    ]


@then("the consumer applies each event once in sequence")
def assert_replay_effects(kernel_postgres, caller_scope, bdd_state) -> None:
    async def inspect():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            cursor = await ConsumerRepository(session, bdd_state["consumer"]).cursor_seq(
                bdd_state["aggregate"]
            )
            return cursor, await projection_count(session, bdd_state["consumer"])

    assert asyncio.run(inspect()) == (2, 2)


@then("repeated delivery after a lost acknowledgement has no second effect")
def repeat_after_lost_ack(kernel_postgres, caller_scope, bdd_state) -> None:
    async def duplicate():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            result = await ConsumerRepository(session, bdd_state["consumer"]).deliver(
                bdd_state["events"][0], projection_for(bdd_state["consumer"])
            )
            return result, await projection_count(session, bdd_state["consumer"])

    result, effects = asyncio.run(duplicate())
    assert result.status is DeliveryStatus.DUPLICATE
    assert effects == len(bdd_state["events"])


@given("a caller creating a task with an initial domain event")
def retained_atomic_record(kernel_postgres, caller_scope, bdd_state) -> None:
    async def create():
        aggregate = aggregate_for(caller_scope)
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            task = await TaskRepository(session).create(task_command(caller_scope))
            event = await EventLogRepository(session).append(
                event_draft(
                    aggregate,
                    "event-1",
                    {"sensitive_input": "do-not-store-this-secret"},
                )
            )
            await AuditRepository(session).append(
                audit_for(caller_scope, task, event), task=task, event=event
            )
            return task, event

    bdd_state["task"], bdd_state["event"] = asyncio.run(create())


@when("any part of the combined transaction fails")
def fail_combined_transaction(kernel_postgres, caller_scope, bdd_state) -> None:
    async def fail():
        aggregate = aggregate_for(caller_scope, "failed-aggregate")
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            task = await TaskRepository(session).create(
                task_command(caller_scope, key="failed-command")
            )
            event = await EventLogRepository(session).append(event_draft(aggregate, "event-failed"))
            bdd_state["failed_task"] = task
            bdd_state["failed_aggregate"] = aggregate
            await AuditRepository(session).append(
                replace(audit_for(caller_scope, task, event), audit_id="audit-1"),
                task=task,
                event=event,
            )

    with pytest.raises(DBAPIError):
        asyncio.run(fail())


@then("no task, event, outbox publication, or success audit is visible")
def assert_failed_transaction_invisible(kernel_postgres, caller_scope, bdd_state) -> None:
    async def inspect():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            task = await TaskRepository(session).get(bdd_state["failed_task"].key)
            head = await EventLogRepository(session).head(bdd_state["failed_aggregate"])
            outbox = await session.execute(
                text(
                    "SELECT count(*) FROM kernel_events.outbox_publications "
                    "WHERE event_id = 'event-failed'"
                )
            )
            audits = await AuditRepository(session).for_task(
                caller_scope.tenant_id,
                caller_scope.caller_id,
                str(bdd_state["failed_task"].task_id),
            )
            return task, head, outbox.scalar_one(), audits

    assert asyncio.run(inspect()) == (None, None, 0, [])


@then("retained audit links the caller, task, event, and revisions without secrets")
def assert_retained_audit(kernel_postgres, caller_scope, bdd_state) -> None:
    async def inspect():
        async with _runtime_session(kernel_postgres, caller_scope) as session:
            records = await AuditRepository(session).for_event(
                caller_scope.tenant_id, caller_scope.caller_id, bdd_state["event"].event_id
            )
            serialized_events = await session.execute(
                text(
                    "SELECT json_agg(row_to_json(domain_events))::text "
                    "FROM kernel_events.domain_events"
                )
            )
            serialized_audits = await session.execute(
                text(
                    "SELECT json_agg(row_to_json(audit_records))::text "
                    "FROM kernel_audit.audit_records"
                )
            )
            return records, serialized_events.scalar_one(), serialized_audits.scalar_one()

    records, serialized_events, serialized_audits = asyncio.run(inspect())
    assert len(records) == 1
    record = records[0]
    assert record.caller_id == caller_scope.caller_id
    assert record.task_id == str(bdd_state["task"].task_id)
    assert record.task_revision == bdd_state["task"].revision
    assert record.event_id == bdd_state["event"].event_id
    assert record.source_revision == bdd_state["event"].aggregate_seq
    assert "do-not-store-this-secret" in serialized_events
    assert "do-not-store-this-secret" not in serialized_audits


@scenario(FEATURE, "Direct SQL cannot persist an event that replay cannot decode")
def test_direct_sql_event_feature() -> None:
    pass


@scenario(FEATURE, "Database JCS agrees with independent canonical vectors")
def test_database_jcs_feature() -> None:
    pass


@given("a valid stored event and a direct SQL writer")
def valid_event_and_writer(session_factory, caller_scope, bdd_state) -> None:
    aggregate, task, event, audit = asyncio.run(_seed(session_factory, caller_scope))
    bdd_state.update(aggregate=aggregate, task=task, event=event, valid_audit=audit)


@when("the writer submits event metadata with an invalid type, schema version, or zero trace id")
def submit_invalid_event_metadata(session_factory, caller_scope, bdd_state) -> None:
    event = bdd_state["event"]
    variants = (
        {"event_type": "Bad Type"},
        {"schema_version": "v1"},
        {"trace_id": "0" * 32},
    )
    errors = []
    for index, changes in enumerate(variants, start=1):
        event_id = f"bdd-invalid-metadata-{index}"
        sequence = event.aggregate_seq + 1
        event_error = asyncio.run(
            _capture_error(
                _write_event(
                    session_factory,
                    caller_scope,
                    bdd_state["aggregate"],
                    sequence,
                    event_id,
                    **changes,
                )
            )
        )
        audit_error = asyncio.run(
            _capture_error(
                _write_correlated_audit(
                    session_factory,
                    caller_scope,
                    bdd_state["valid_audit"],
                    event_id,
                    sequence,
                )
            )
        )
        errors.append((event_id, event_error, audit_error))
    bdd_state["metadata_errors"] = errors


@then("every invalid event is rejected without a source row or correlated audit")
def assert_invalid_metadata_rejected(session_factory, caller_scope, bdd_state) -> None:
    async def inspect():
        results = []
        for event_id, event_error, audit_error in bdd_state["metadata_errors"]:
            async with caller_transaction(session_factory, caller_scope) as session:
                count = await session.execute(
                    text("SELECT count(*) FROM kernel_events.domain_events WHERE event_id = :id"),
                    {"id": event_id},
                )
                audits = await AuditRepository(session).for_event(
                    caller_scope.tenant_id, caller_scope.caller_id, event_id
                )
                results.append((event_error, audit_error, count.scalar_one(), audits))
        return results

    for event_error, audit_error, count, audits in asyncio.run(inspect()):
        assert event_error is not None
        assert audit_error is not None
        assert count == 0
        assert audits == []


@when("the writer submits a payload with invalid canonical bytes or a mismatched digest")
def submit_invalid_payloads(session_factory, caller_scope, bdd_state) -> None:
    variants = (
        ('{ "a": 1, "b": [ 2, true ] }', {"a": 1, "b": [2, True]}, None),
        ('{"b":[2,true],"a":1}', {"a": 1, "b": [2, True]}, None),
        ('{"value":1e0}', {"value": 1}, None),
        ('{"value":1}', {"value": 1}, "sha256:" + "0" * 64),
    )
    event = bdd_state["event"]
    errors = []
    for index, (payload_text, expected, wrong_hash) in enumerate(variants, start=1):
        event_id = f"bdd-invalid-payload-{index}"
        sequence = event.aggregate_seq + 1
        event_error = asyncio.run(
            _capture_error(
                _write_event(
                    session_factory,
                    caller_scope,
                    bdd_state["aggregate"],
                    sequence,
                    event_id,
                    payload_text=payload_text,
                    payload_hash=wrong_hash or digest(expected),
                )
            )
        )
        audit_error = asyncio.run(
            _capture_error(
                _write_correlated_audit(
                    session_factory,
                    caller_scope,
                    bdd_state["valid_audit"],
                    event_id,
                    sequence,
                )
            )
        )
        errors.append((event_id, event_error, audit_error))
    bdd_state["payload_errors"] = errors


@then("the payload is rejected without changing the valid event replay or audit history")
def assert_invalid_payloads_preserve_history(session_factory, caller_scope, bdd_state) -> None:
    async def inspect():
        async with caller_transaction(session_factory, caller_scope) as session:
            for event_id, event_error, audit_error in bdd_state["payload_errors"]:
                count = await session.execute(
                    text("SELECT count(*) FROM kernel_events.domain_events WHERE event_id = :id"),
                    {"id": event_id},
                )
                audits = await AuditRepository(session).for_event(
                    caller_scope.tenant_id, caller_scope.caller_id, event_id
                )
                assert event_error is not None
                assert audit_error is not None
                assert count.scalar_one() == 0
                assert audits == []
            replayed = await EventLogRepository(session).replay(bdd_state["aggregate"])
            retained = await AuditRepository(session).for_event(
                caller_scope.tenant_id,
                caller_scope.caller_id,
                bdd_state["event"].event_id,
            )
            return replayed, retained

    replayed, retained = asyncio.run(inspect())
    assert [item.event_id for item in replayed] == [bdd_state["event"].event_id]
    assert len(retained) == 1


@given(
    "canonical vectors for Unicode, NUL and control characters, NFC and NFD, emoji keys, "
    "numbers, nesting, ordering, "
    "and whitespace"
)
def canonical_vectors(session_factory, caller_scope, bdd_state) -> None:
    vectors = [
        {"unicode": "你好 café"},
        {"nfc": "é", "nfd": "e\u0301"},
        {"numbers": [0, -0.0, 1e-7, 1e20, 1e21, 9007199254740991]},
        {"😀": 1, "�": 2, "\uffff": 3},
        {"z": [{"b": 2, "a": 1}], "a": {"😀": "x"}},
        {"text": " a \n\t😀 "},
        {
            "actual": "\0",
            "literal": "\\u0000",
            "\0": "actual-nul-key",
            "\\u0000": "literal-escape-key",
        },
        {"controls": "".join(chr(value) for value in range(1, 32)), "pair": "😀"},
    ]
    aggregate = aggregate_for(caller_scope, "golden-vectors")

    async def create_task():
        async with caller_transaction(session_factory, caller_scope) as session:
            return await TaskRepository(session).create(task_command(caller_scope))

    bdd_state["aggregate"] = aggregate
    bdd_state["task"] = asyncio.run(create_task())
    bdd_state["vectors"] = vectors
    bdd_state["golden"] = [(canonical_bytes(value), digest(value)) for value in vectors]


@when("the repository and direct SQL writer persist those vectors")
def persist_canonical_vectors(session_factory, caller_scope, bdd_state) -> None:
    aggregate = bdd_state["aggregate"]
    event_ids = []
    for index, (value, (jcs, payload_hash)) in enumerate(
        zip(bdd_state["vectors"], bdd_state["golden"], strict=True)
    ):
        event_id = f"golden-{index}"
        sequence = index + 1
        if index % 2 == 0:

            async def append_repository(value=value, event_id=event_id, aggregate=aggregate):
                async with caller_transaction(session_factory, caller_scope) as session:
                    await EventLogRepository(session).append(
                        event_draft(aggregate, event_id, value)
                    )

            asyncio.run(append_repository())
        else:
            asyncio.run(
                _write_event(
                    session_factory,
                    caller_scope,
                    aggregate,
                    sequence,
                    event_id,
                    payload_text=jcs.decode("utf-8"),
                    payload_jcs=jcs,
                    payload_hash=payload_hash,
                )
            )
        event_ids.append(event_id)
    bdd_state["event_ids"] = event_ids


@then(
    "the database independently computes the same canonical bytes and SHA-256 digest "
    "as the golden implementation"
)
def assert_database_matches_golden(session_factory, caller_scope, bdd_state) -> None:
    async def inspect():
        rows = {}
        async with caller_transaction(session_factory, caller_scope) as session:
            for index, event_id in enumerate(bdd_state["event_ids"]):
                result = await session.execute(
                    text(
                        "SELECT payload_source, payload_jcs, payload_hash, "
                        "encode(sha256(payload_jcs), 'hex') AS database_hash "
                        "FROM kernel_events.domain_events WHERE event_id = :event_id"
                    ),
                    {"event_id": event_id},
                )
                rows[event_id] = (index, result.mappings().one())
        return rows

    rows = asyncio.run(inspect())
    for _event_id, (index, row) in rows.items():
        expected_jcs, expected_hash = bdd_state["golden"][index]
        assert bytes(row["payload_jcs"]) == expected_jcs
        assert row["payload_hash"] == expected_hash
        assert row["database_hash"] == expected_hash.removeprefix("sha256:")
        # Source retains original number lexemes; it is not a canonical declaration.
        assert isinstance(row["payload_source"], str)
        if index == NUMBER_VECTOR_INDEX:
            assert "1e+20" in row["payload_source"]
            assert b"100000000000000000000" in expected_jcs


@then("valid events replay with the same payload and digest used by their audit records")
def assert_valid_replay_and_audit(session_factory, caller_scope, bdd_state) -> None:
    async def inspect():
        async with caller_transaction(session_factory, caller_scope) as session:
            replayed = await EventLogRepository(session).replay(bdd_state["aggregate"])
            for event in replayed:
                await AuditRepository(session).append(
                    audit_for(
                        caller_scope,
                        bdd_state["task"],
                        event,
                        audit_id=f"audit-{event.event_id}",
                    ),
                    task=bdd_state["task"],
                    event=event,
                )
            audits = []
            for event in replayed:
                records = await AuditRepository(session).for_event(
                    caller_scope.tenant_id, caller_scope.caller_id, event.event_id
                )
                audits.append((event, records))
            return replayed, audits

    replayed, audits = asyncio.run(inspect())
    assert len(replayed) == len(bdd_state["vectors"])
    for event, records in audits:
        index = int(event.event_id.removeprefix("golden-"))
        assert event.payload == bdd_state["vectors"][index]
        assert event.payload_hash == bdd_state["golden"][index][1]
        assert len(records) == 1
        assert records[0].event_aggregate_seq == event.aggregate_seq


@then("noncanonical or excessive input fails closed with a complete transaction rollback")
def assert_excessive_input_rolls_back(session_factory, caller_scope, bdd_state) -> None:
    deep = None
    for _ in range(65):
        deep = [deep]
    cases: dict[str, tuple[Any, str]] = {"noncanonical": ({"value": 1}, '{"value": 1}')}
    for name, value in (("depth", deep), ("size", {"value": "x" * 1_048_576})):
        cases[name] = (value, canonical_bytes(value).decode("utf-8"))

    for name, (value, payload_text) in cases.items():

        async def fail(name=name, value=value, payload_text=payload_text):
            async with caller_transaction(session_factory, caller_scope) as session:
                repository = EventLogRepository(session)
                before = await repository.head(bdd_state["aggregate"])
                assert before is not None
                candidate = await repository.append(
                    event_draft(bdd_state["aggregate"], f"rollback-{name}")
                )
                await AuditRepository(session).append(
                    audit_for(
                        caller_scope,
                        bdd_state["task"],
                        candidate,
                        audit_id=f"audit-rollback-{name}",
                    ),
                    task=bdd_state["task"],
                    event=candidate,
                )
                await _advance_head_and_insert(
                    session,
                    bdd_state["aggregate"],
                    candidate.aggregate_seq + 1,
                    f"excessive-{name}",
                    payload_text=payload_text,
                    payload_jcs=payload_text.encode(),
                    payload_hash=digest(value),
                )
                return before

        with pytest.raises(DBAPIError):
            asyncio.run(fail())

        async def inspect(name=name):
            async with caller_transaction(session_factory, caller_scope) as session:
                head = await EventLogRepository(session).head(bdd_state["aggregate"])
                candidates = await session.execute(
                    text(
                        "SELECT count(*) FROM kernel_events.domain_events "
                        "WHERE event_id IN (:candidate, :invalid)"
                    ),
                    {"candidate": f"rollback-{name}", "invalid": f"excessive-{name}"},
                )
                outbox = await session.execute(
                    text(
                        "SELECT count(*) FROM kernel_events.outbox_publications "
                        "WHERE event_id = :candidate"
                    ),
                    {"candidate": f"rollback-{name}"},
                )
                audits = await AuditRepository(session).for_event(
                    caller_scope.tenant_id, caller_scope.caller_id, f"rollback-{name}"
                )
                return head, candidates.scalar_one(), outbox.scalar_one(), audits

        head, candidates, outbox, audits = asyncio.run(inspect())
        assert head is not None
        assert head[0] == len(bdd_state["vectors"])
        assert candidates == 0
        assert outbox == 0
        assert audits == []
