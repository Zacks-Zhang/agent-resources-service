from __future__ import annotations

import asyncio
import uuid
from dataclasses import replace

import pytest
from integration.kernel.kernel_steps import (
    DIGEST,
    OTHER_DIGEST,
    aggregate_for,
    audit_for,
    event_draft,
    task_command,
)
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.kernel.audit import AuditRepository
from ars.kernel.events import EventLogRepository
from ars.kernel.tasks import (
    AttemptState,
    IdempotencyConflictError,
    Resolution,
    ResolutionConflictError,
    ScopeViolationError,
    StaleLeaseError,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)


async def _create(factory, scope, command=None):
    command = command or task_command(scope)
    async with caller_transaction(factory, scope) as session:
        task = await TaskRepository(session).create(command)
    return task


@pytest.mark.asyncio
async def test_idempotency_returns_original_and_rejects_different_hash(
    session_factory, caller_scope
) -> None:
    command = task_command(caller_scope)
    original = await _create(session_factory, caller_scope, command)
    same = await _create(session_factory, caller_scope, replace(command, task_id=uuid.uuid4()))
    assert same.task_id == original.task_id
    assert same.revision == original.revision

    with pytest.raises(IdempotencyConflictError):
        await _create(
            session_factory,
            caller_scope,
            replace(command, task_id=uuid.uuid4(), request_hash=OTHER_DIGEST),
        )
    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(text("SELECT count(*) FROM kernel_tasks.tasks"))
        assert count.scalar_one() == 1


@pytest.mark.asyncio
async def test_stale_owner_cannot_renew_prepare_authorize_or_complete(
    session_factory, caller_scope
) -> None:
    task = await _create(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        acquired = await TaskRepository(session).acquire(task.key, "worker-a", 1)
        assert acquired is not None
        stale = acquired.current_lease()
    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        current_task = await TaskRepository(session).acquire(task.key, "worker-b", 30)
        assert current_task is not None
        current = current_task.current_lease()
        assert current.fencing_epoch > stale.fencing_epoch

    outcome = TaskOutcome(
        status=TaskStatus.SUCCEEDED,
        result_ref="result://task/1",
        result_digest=DIGEST,
    )
    for operation in ("renew", "prepare", "authorize", "complete"):
        with pytest.raises(StaleLeaseError):
            async with caller_transaction(session_factory, caller_scope) as session:
                repository = TaskRepository(session)
                if operation == "renew":
                    await repository.renew(stale)
                elif operation == "prepare":
                    await repository.prepare_attempt(stale)
                elif operation == "authorize":
                    await repository.authorize_send(stale)
                else:
                    await repository.complete(stale, outcome)

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        renewed = await repository.renew(current)
        completed = await repository.complete(renewed.current_lease(), outcome)
        assert completed.status is TaskStatus.SUCCEEDED
        assert completed.fencing_epoch == current.fencing_epoch


@pytest.mark.asyncio
async def test_authorized_attempt_recovers_as_unknown_and_resolution_is_independent(
    session_factory, caller_scope
) -> None:
    task = await _create(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        first_lease = acquired.current_lease()
        prepared = await repository.prepare_attempt(first_lease)
        authorized = await repository.authorize_send(first_lease)
        assert prepared.state is AttemptState.PREPARED
        assert authorized.state is AttemptState.SEND_AUTHORIZED
        provider_key = authorized.provider_idempotency_key

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor_task = await repository.acquire(task.key, "worker-b", 30)
        assert successor_task is not None
        successor = successor_task.current_lease()
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None
        assert recovered.state is AttemptState.OUTCOME_UNKNOWN
        assert recovered.provider_idempotency_key == provider_key
    with pytest.raises(StaleLeaseError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).authorize_send(successor)

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        unknown = await repository.get(task.key)
        assert unknown is not None
        assert unknown.status is TaskStatus.OUTCOME_UNKNOWN
        assert unknown.resolution_outcome is None
        attempts = await session.execute(text("SELECT count(*) FROM kernel_tasks.task_attempts"))
        assert attempts.scalar_one() == 1
        resolution = Resolution(TaskStatus.SUCCEEDED, DIGEST, "provider-request-1")
        resolved = await repository.resolve_unknown(task.key, resolution)
        assert resolved is not None
        assert resolved.status is TaskStatus.OUTCOME_UNKNOWN
        assert resolved.resolution_outcome is TaskStatus.SUCCEEDED
        assert resolved.resolved_at is not None
        repeated = await repository.resolve_unknown(task.key, resolution)
        assert repeated is not None
        assert repeated.revision == resolved.revision
    with pytest.raises(ResolutionConflictError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).resolve_unknown(
                task.key, Resolution(TaskStatus.FAILED, OTHER_DIGEST)
            )
    async with caller_transaction(session_factory, caller_scope) as session:
        persisted = await TaskRepository(session).get(task.key)
        assert persisted is not None
        assert persisted.resolution_outcome is TaskStatus.SUCCEEDED
        assert persisted.resolution_evidence_digest == DIGEST


@pytest.mark.asyncio
async def test_prepared_attempt_can_be_safely_taken_over(session_factory, caller_scope) -> None:
    task = await _create(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        await repository.prepare_attempt(acquired.current_lease())
    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor_task = await repository.acquire(task.key, "worker-b", 30)
        assert successor_task is not None
        successor = successor_task.current_lease()
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None
        assert recovered.state is AttemptState.CANCELLED
        prepared = await repository.prepare_attempt(successor)
        authorized = await repository.authorize_send(successor)
        assert prepared.attempt == successor.attempt
        assert authorized.state is AttemptState.SEND_AUTHORIZED


@pytest.mark.asyncio
async def test_task_event_outbox_audit_atomicity_correlation_and_secret_scan(
    session_factory, caller_scope
) -> None:
    command = task_command(caller_scope)
    aggregate = aggregate_for(caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        task = await TaskRepository(session).create(command)
        event = await EventLogRepository(session).append(
            event_draft(
                aggregate,
                "event-atomic",
                {"sensitive_input": "do-not-store-this-secret"},
            )
        )
        await AuditRepository(session).append(
            audit_for(caller_scope, task, event), task=task, event=event
        )

    failed_command = task_command(caller_scope, key="failing-command")
    failed_aggregate = aggregate_for(caller_scope, "failed-aggregate")
    with pytest.raises(DBAPIError):
        async with caller_transaction(session_factory, caller_scope) as session:
            failed_task = await TaskRepository(session).create(failed_command)
            failed_event = await EventLogRepository(session).append(
                event_draft(failed_aggregate, "event-rolled-back")
            )
            duplicate = replace(
                audit_for(caller_scope, failed_task, failed_event), audit_id="audit-1"
            )
            await AuditRepository(session).append(duplicate, task=failed_task, event=failed_event)

    async with caller_transaction(session_factory, caller_scope) as session:
        assert await TaskRepository(session).get(failed_task.key) is None
        assert await EventLogRepository(session).head(failed_aggregate) is None
        publications = await session.execute(
            text("SELECT count(*) FROM kernel_events.outbox_publications WHERE event_id = :id"),
            {"id": "event-rolled-back"},
        )
        assert publications.scalar_one() == 0
        audits = await AuditRepository(session).for_task(
            caller_scope.tenant_id, caller_scope.caller_id, str(task.task_id)
        )
        assert len(audits) == 1
        by_event = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event.event_id
        )
        assert by_event == audits
        stored = audits[0]
        assert stored.task_revision == task.revision
        assert stored.event_aggregate_seq == event.aggregate_seq
        assert stored.source_revision == event.aggregate_seq
        serialized_events = await session.execute(
            text(
                "SELECT json_agg(row_to_json(domain_events))::text FROM kernel_events.domain_events"
            )
        )
        assert "do-not-store-this-secret" in serialized_events.scalar_one()
        serialized_audits = await session.execute(
            text(
                "SELECT json_agg(row_to_json(audit_records))::text FROM kernel_audit.audit_records"
            )
        )
        assert "do-not-store-this-secret" not in serialized_audits.scalar_one()


@pytest.mark.asyncio
async def test_repository_cannot_rebind_authenticated_caller_scope(
    session_factory, caller_scope
) -> None:
    task = await _create(session_factory, caller_scope)
    other = CallerScope(caller_scope.tenant_id, "caller-other")
    with pytest.raises(ScopeViolationError):
        async with caller_transaction(session_factory, other) as session:
            await TaskRepository(session).acquire(task.key, "attacker-worker")
    async with caller_transaction(session_factory, other) as session:
        assert await TaskRepository(session).get(task.key) is None

    own_missing_key = replace(task.key, caller_id=other.caller_id)
    async with caller_transaction(session_factory, other) as session:
        assert await TaskRepository(session).get(own_missing_key) is None
    async with caller_transaction(session_factory, caller_scope) as session:
        retained = await TaskRepository(session).get(task.key)
        assert retained is not None
        assert retained.task_id == task.task_id
