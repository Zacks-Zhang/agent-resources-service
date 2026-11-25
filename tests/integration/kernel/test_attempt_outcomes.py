from __future__ import annotations

import pytest
from integration.kernel.kernel_steps import DIGEST, task_command
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.tasks import (
    AttemptState,
    InvalidAttemptStateError,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)


async def _stored_attempt(session: AsyncSession):
    result = await session.execute(
        text(
            "SELECT state, authorized_at, completed_at, error_code, error_digest "
            "FROM kernel_tasks.task_attempts"
        )
    )
    return result.mappings().one()


@pytest.mark.asyncio
async def test_prepared_attempt_can_fail_without_fabricating_send_authorization(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 30)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        failed = await repository.complete_attempt(
            lease,
            TaskOutcome(TaskStatus.FAILED, error_code="pre_send_failed", error_digest=DIGEST),
        )
        assert failed.state is AttemptState.FAILED
        assert failed.authorized_at is None

    async with caller_transaction(session_factory, caller_scope) as session:
        persisted = await TaskRepository(session).get(task.key)
        assert persisted is not None and persisted.status is TaskStatus.FAILED
        assert persisted.status is not TaskStatus.OUTCOME_UNKNOWN
        assert persisted.error_code == "pre_send_failed"
        assert persisted.error_digest == DIGEST
        assert persisted.result_ref is None and persisted.result_digest is None
        attempt = await _stored_attempt(session)
        assert attempt["state"] == "FAILED"
        assert attempt["authorized_at"] is None
        assert attempt["error_code"] == "pre_send_failed"
        assert attempt["error_digest"] == DIGEST


@pytest.mark.asyncio
async def test_authorized_attempt_failure_preserves_authorization_evidence(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 30)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        authorized = await repository.authorize_send(lease)
        assert authorized.authorized_at is not None
        failed = await repository.complete_attempt(
            lease,
            TaskOutcome(
                TaskStatus.FAILED,
                error_code="upstream_failed",
                error_digest=DIGEST,
                provider_request_id="provider-request-1",
            ),
        )
        assert failed.state is AttemptState.FAILED
        assert failed.authorized_at == authorized.authorized_at

    async with caller_transaction(session_factory, caller_scope) as session:
        persisted = await TaskRepository(session).get(task.key)
        assert persisted is not None and persisted.status is TaskStatus.FAILED
        assert persisted.status is not TaskStatus.OUTCOME_UNKNOWN
        assert persisted.error_code == "upstream_failed"
        assert persisted.provider_request_id == "provider-request-1"
        attempt = await _stored_attempt(session)
        assert attempt["state"] == "FAILED"
        assert attempt["authorized_at"] == authorized.authorized_at
        assert attempt["error_code"] == "upstream_failed"
        assert attempt["error_digest"] == DIGEST


@pytest.mark.asyncio
async def test_authorized_attempt_cannot_be_cancelled_without_recovery(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 30)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        authorized = await repository.authorize_send(lease)
        before = await repository.get(task.key)
        assert before is not None

    with pytest.raises(InvalidAttemptStateError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).complete_attempt(lease, TaskOutcome(TaskStatus.CANCELLED))
    cause = error_info.value.__cause__
    assert isinstance(cause, DBAPIError)
    assert getattr(cause.orig, "sqlstate", None) == "T0005"

    async with caller_transaction(session_factory, caller_scope) as session:
        persisted = await TaskRepository(session).get(task.key)
        assert persisted == before
        assert persisted is not None
        assert (
            persisted.status,
            persisted.revision,
            persisted.completed_at,
            persisted.updated_at,
        ) == (
            TaskStatus.RUNNING,
            before.revision,
            None,
            before.updated_at,
        )
        attempt = await _stored_attempt(session)
        assert attempt["state"] == "SEND_AUTHORIZED"
        assert attempt["authorized_at"] == authorized.authorized_at
        assert attempt["completed_at"] is None


@pytest.mark.asyncio
async def test_prepared_attempt_can_be_cancelled_before_send(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 30)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        cancelled = await repository.complete_attempt(lease, TaskOutcome(TaskStatus.CANCELLED))
        assert cancelled.state is AttemptState.CANCELLED
        assert cancelled.authorized_at is None

    async with caller_transaction(session_factory, caller_scope) as session:
        persisted = await TaskRepository(session).get(task.key)
        assert persisted is not None and persisted.status is TaskStatus.CANCELLED
        attempt = await _stored_attempt(session)
        assert attempt["state"] == "CANCELLED"
        assert attempt["authorized_at"] is None
