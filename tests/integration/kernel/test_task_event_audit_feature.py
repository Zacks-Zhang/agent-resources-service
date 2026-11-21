from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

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
from pytest_bdd import given, scenario, then, when
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.audit import AuditRepository
from ars.kernel.events import ConsumerRepository, DeliveryStatus, EventLogRepository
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


@asynccontextmanager
async def _runtime_session(runtime, scope):
    engine = create_async_engine(runtime.application_url, poolclass=NullPool)
    try:
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with caller_transaction(factory, scope) as session:
            yield session
    finally:
        await engine.dispose()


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
