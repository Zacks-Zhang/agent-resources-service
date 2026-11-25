from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from integration.kernel.runtime import (
    CallerScope,
    KernelPostgres,
    caller_transaction,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.tasks import (
    AttemptState,
    CreateTask,
    Lease,
    StaleLeaseError,
    Task,
    TaskAttempt,
    TaskRepository,
    TaskStatus,
)

DIGEST = "a" * 64
SECOND_ATTEMPT = 2
RECOVERY_WORKERS = 2
RESULT_REF = "result://task/adversarial"


def _task_command(scope: CallerScope) -> CreateTask:
    return CreateTask(
        tenant_id=scope.tenant_id,
        caller_id=scope.caller_id,
        credential_id="credential-adversarial",
        authz_context_hash=DIGEST,
        owner_digest=DIGEST,
        domain="model",
        operation="invoke",
        idempotency_key="adversarial",
        request_hash=DIGEST,
    )


async def _recover_twice(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    task: Task,
    successor: Lease,
) -> list[TaskAttempt | None]:
    admin = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    lock_connection = await admin.connect()
    await lock_connection.begin()
    pending: list[asyncio.Task[TaskAttempt | None]] = []
    try:
        await lock_connection.execute(
            text("SELECT task_id FROM kernel_tasks.tasks WHERE task_id = :task_id FOR UPDATE"),
            {"task_id": task.task_id},
        )

        async def recover() -> TaskAttempt | None:
            async with caller_transaction(session_factory, caller_scope) as session:
                return await TaskRepository(session).recover_attempt(successor)

        pending = [asyncio.create_task(recover()) for _ in range(RECOVERY_WORKERS)]
        blocked = 0
        for _ in range(100):
            async with admin.connect() as activity:
                result = await activity.execute(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE datname = current_database() "
                        "AND query LIKE '%kernel_tasks.recover_attempt%' "
                        "AND wait_event_type = 'Lock'"
                    )
                )
                blocked = result.scalar_one()
            if blocked == RECOVERY_WORKERS:
                break
            await asyncio.sleep(0.05)
        assert blocked == RECOVERY_WORKERS, (
            f"failed to synchronize both recover calls; blocked={blocked}"
        )

        await lock_connection.rollback()
        return await asyncio.wait_for(asyncio.gather(*pending), timeout=15)
    finally:
        for operation in pending:
            if not operation.done():
                operation.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        await lock_connection.close()
        await admin.dispose()


@pytest.mark.parametrize(
    "outcome",
    [
        pytest.param({"status": "running"}, id="nonterminal-running"),
        pytest.param({"status": "outcome_unknown"}, id="nonterminal-outcome-unknown"),
        pytest.param(
            {"status": "succeeded", "result_digest": DIGEST}, id="success-missing-result-ref"
        ),
        pytest.param(
            {"status": "succeeded", "result_ref": RESULT_REF}, id="success-missing-result-digest"
        ),
        pytest.param(
            {"status": "succeeded", "result_ref": "", "result_digest": DIGEST},
            id="success-empty-result-ref",
        ),
        pytest.param(
            {"status": "succeeded", "result_ref": "   ", "result_digest": DIGEST},
            id="success-whitespace-result-ref",
        ),
        pytest.param(
            {"status": "succeeded", "result_ref": "\u00a0" + RESULT_REF, "result_digest": DIGEST},
            id="success-leading-nbsp-result-ref",
        ),
        pytest.param(
            {"status": "succeeded", "result_ref": "r" * 1025, "result_digest": DIGEST},
            id="success-overlong-result-ref",
        ),
        pytest.param(
            {
                "status": "succeeded",
                "result_ref": RESULT_REF,
                "result_digest": DIGEST,
                "error_code": "unexpected_error",
                "error_digest": DIGEST,
            },
            id="success-with-error",
        ),
        pytest.param({"status": "failed", "error_digest": DIGEST}, id="failure-missing-error-code"),
        pytest.param(
            {"status": "failed", "error_code": "upstream_failed"},
            id="failure-missing-error-digest",
        ),
        pytest.param(
            {
                "status": "failed",
                "error_code": "upstream_failed",
                "error_digest": DIGEST,
                "result_ref": RESULT_REF,
                "result_digest": DIGEST,
            },
            id="failure-with-result",
        ),
        pytest.param(
            {"status": "cancelled", "result_ref": RESULT_REF, "result_digest": DIGEST},
            id="cancel-with-result",
        ),
        pytest.param(
            {"status": "cancelled", "error_code": "unexpected_error", "error_digest": DIGEST},
            id="cancel-with-error",
        ),
    ],
)
@pytest.mark.asyncio
async def test_sql_complete_task_rejects_invalid_status_and_outcome_without_writes(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    outcome: dict[str, str],
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(_task_command(caller_scope))
        acquired = await repository.acquire(task.key, "raw-sql-owner", 30)
        assert acquired is not None
        before = acquired
        lease = acquired.current_lease()

    params = {
        "tenant_id": caller_scope.tenant_id,
        "caller_id": caller_scope.caller_id,
        "task_id": task.task_id,
        "owner": lease.owner,
        "attempt": lease.attempt,
        "lease_epoch": lease.lease_epoch,
        "fencing_epoch": lease.fencing_epoch,
        "result_ref": None,
        "result_digest": None,
        "error_code": None,
        "error_digest": None,
        "provider_request_id": None,
    } | outcome
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(
                text(
                    "SELECT * FROM kernel_tasks.complete_task("
                    ":tenant_id, :caller_id, :task_id, :owner, :attempt, :lease_epoch, "
                    ":fencing_epoch, :status, :result_ref, :result_digest, :error_code, "
                    ":error_digest, :provider_request_id)"
                ),
                params,
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "T0003"

    async with caller_transaction(session_factory, caller_scope) as session:
        after = await TaskRepository(session).get(task.key)
    assert after == before
    assert after is not None
    assert (after.status, after.revision, after.completed_at, after.updated_at) == (
        TaskStatus.RUNNING,
        before.revision,
        None,
        before.updated_at,
    )


@pytest.mark.parametrize("authorize", [False, True], ids=["prepared", "send-authorized"])
@pytest.mark.asyncio
async def test_concurrent_recover_is_single_effect_and_retry_is_stable(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    authorize: bool,
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(_task_command(caller_scope))
        first = await repository.acquire(task.key, "first-owner", 1)
        assert first is not None
        first_lease = first.current_lease()
        await repository.prepare_attempt(first_lease)
        if authorize:
            await repository.authorize_send(first_lease)

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        successor_task = await TaskRepository(session).acquire(task.key, "successor", 30)
        assert successor_task is not None
        successor = successor_task.current_lease()
        before_revision = successor_task.revision

    recovered = await _recover_twice(
        kernel_postgres, session_factory, caller_scope, task, successor
    )
    expected_state = AttemptState.OUTCOME_UNKNOWN if authorize else AttemptState.CANCELLED
    assert recovered[0] is not None and recovered[0].state is expected_state

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        repeated = await repository.recover_attempt(successor)
        stored = await repository.get(task.key)
    assert stored is not None and stored.revision == before_revision + 1
    expected_status = TaskStatus.OUTCOME_UNKNOWN if authorize else TaskStatus.RUNNING
    assert stored.status is expected_status
    assert recovered[0] == recovered[1]
    assert repeated == recovered[0]

    with pytest.raises(StaleLeaseError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).recover_attempt(replace(successor, owner="old-owner"))
    async with caller_transaction(session_factory, caller_scope) as session:
        fenced = await TaskRepository(session).get(task.key)
    assert fenced == stored


@pytest.mark.asyncio
async def test_sql_create_task_rejects_unsupported_domain_without_writes(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
) -> None:
    command = _task_command(caller_scope)
    params = command.__dict__ | {"domain": "custom"}
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(
                text(
                    "SELECT * FROM kernel_tasks.create_task("
                    ":tenant_id, :caller_id, :task_id, :credential_id, :authz_context_hash, "
                    ":owner_digest, :domain, :operation, :idempotency_key, :request_hash, "
                    ":deadline_at)"
                ),
                params,
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "23514"

    async with caller_transaction(session_factory, caller_scope) as session:
        stored = await session.execute(
            text("SELECT count(*) FROM kernel_tasks.tasks WHERE task_id = :task_id"),
            {"task_id": command.task_id},
        )
        assert stored.scalar_one() == 0


@pytest.mark.parametrize("operation", ("prepare", "authorize", "complete", "complete_task"))
@pytest.mark.asyncio
async def test_direct_sql_cannot_skip_unreconciled_attempts(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    operation: str,
) -> None:
    sink = 0
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(_task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        await repository.authorize_send(lease)

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        acquired = await TaskRepository(session).acquire(task.key, "worker-b", 1)
        assert acquired is not None and acquired.attempt == SECOND_ATTEMPT

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        acquired = await repository.acquire(task.key, "worker-c", 30)
        assert acquired is not None
        successor = acquired.current_lease()
        parameters = {
            "tenant_id": successor.key.tenant_id,
            "caller_id": successor.key.caller_id,
            "task_id": successor.key.task_id,
            "owner": successor.owner,
            "attempt": successor.attempt,
            "lease_epoch": successor.lease_epoch,
            "fencing_epoch": successor.fencing_epoch,
        }
        if operation != "prepare":
            admin = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
            try:
                async with admin.begin() as connection:
                    await connection.execute(
                        text(
                            "INSERT INTO kernel_tasks.task_attempts ("
                            "tenant_id, caller_id, task_id, attempt, request_hash, "
                            "provider_idempotency_key, state, lease_owner, lease_epoch, "
                            "fencing_epoch, authorized_at"
                            ") VALUES ("
                            ":tenant_id, :caller_id, :task_id, :attempt, :request_hash, "
                            ":provider_key, :state, :owner, :lease_epoch, :fencing_epoch, "
                            "CASE WHEN :state = 'SEND_AUTHORIZED' THEN now() ELSE NULL END)"
                        ),
                        parameters
                        | {
                            "request_hash": acquired.request_hash,
                            "provider_key": f"ars:{task.task_id}:3",
                            "state": "PREPARED" if operation == "authorize" else "SEND_AUTHORIZED",
                        },
                    )
            finally:
                await admin.dispose()

        with pytest.raises(DBAPIError) as error_info:
            if operation == "prepare":
                await session.execute(
                    text(
                        "SELECT * FROM kernel_tasks.prepare_attempt("
                        ":tenant_id, :caller_id, :task_id, :owner, :attempt, "
                        ":lease_epoch, :fencing_epoch)"
                    ),
                    parameters,
                )
            elif operation == "authorize":
                await session.execute(
                    text(
                        "SELECT * FROM kernel_tasks.authorize_send("
                        ":tenant_id, :caller_id, :task_id, :owner, :attempt, "
                        ":lease_epoch, :fencing_epoch)"
                    ),
                    parameters,
                )
            elif operation == "complete":
                await session.execute(
                    text(
                        "SELECT * FROM kernel_tasks.complete_attempt("
                        ":tenant_id, :caller_id, :task_id, :owner, :attempt, "
                        ":lease_epoch, :fencing_epoch, 'succeeded', :result_ref, "
                        ":result_digest, NULL, NULL, 'provider-gap')"
                    ),
                    parameters | {"result_ref": "result://gap", "result_digest": DIGEST},
                )
            else:
                await session.execute(
                    text(
                        "SELECT * FROM kernel_tasks.complete_task("
                        ":tenant_id, :caller_id, :task_id, :owner, :attempt, "
                        ":lease_epoch, :fencing_epoch, 'succeeded', :result_ref, "
                        ":result_digest, NULL, NULL, 'provider-gap')"
                    ),
                    parameters | {"result_ref": "result://gap", "result_digest": DIGEST},
                )
        assert getattr(error_info.value.orig, "sqlstate", None) == "T0005"
        assert sink == 0

    async with caller_transaction(session_factory, caller_scope) as session:
        current = await TaskRepository(session).get(task.key)
        assert current is not None and current.status is TaskStatus.RUNNING
        attempts = await session.execute(
            text("SELECT attempt, state FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        rows = attempts.all()
        assert rows[0] == (1, "SEND_AUTHORIZED")
        assert all(state != "SUCCEEDED" for _, state in rows)


@pytest.mark.parametrize("domain", ["skill", "mcp", "knowledge", "ontology", "memory", "model"])
@pytest.mark.asyncio
async def test_supported_domains_create_and_read(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    domain: str,
) -> None:
    command = replace(_task_command(caller_scope), domain=domain)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(command)
        stored = await repository.get(task.key)
    assert task.domain == domain
    assert stored == task


@pytest.mark.parametrize(
    "owner",
    [
        pytest.param("", id="empty"),
        pytest.param(" owner", id="leading-whitespace"),
        pytest.param("x" * 256, id="overlong"),
    ],
)
@pytest.mark.asyncio
async def test_sql_acquire_rejects_invalid_owner_without_writes(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    owner: str,
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        before = await TaskRepository(session).create(_task_command(caller_scope))

    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(
                text(
                    "SELECT * FROM kernel_tasks.acquire_task("
                    ":tenant_id, :caller_id, :task_id, :owner, 30)"
                ),
                {
                    "tenant_id": caller_scope.tenant_id,
                    "caller_id": caller_scope.caller_id,
                    "task_id": before.task_id,
                    "owner": owner,
                },
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"

    async with caller_transaction(session_factory, caller_scope) as session:
        after = await TaskRepository(session).get(before.key)
    assert after == before
    assert after is not None
    assert (after.status, after.revision, after.lease_owner) == (
        TaskStatus.QUEUED,
        before.revision,
        None,
    )


@pytest.mark.parametrize(
    ("field", "scope"),
    [
        ("tenant_id", CallerScope("bad/tenant", "caller-safe")),
        ("caller_id", CallerScope("tenant-safe", "bad/caller")),
    ],
)
@pytest.mark.asyncio
async def test_sql_create_task_rejects_invalid_scope_without_writes(
    session_factory: async_sessionmaker[AsyncSession],
    field: str,
    scope: CallerScope,
) -> None:
    command = _task_command(CallerScope("tenant-safe", "caller-safe"))
    params = command.__dict__ | {field: getattr(scope, field)}
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, scope) as session:
            await session.execute(
                text(
                    "SELECT * FROM kernel_tasks.create_task("
                    ":tenant_id, :caller_id, :task_id, :credential_id, :authz_context_hash, "
                    ":owner_digest, :domain, :operation, :idempotency_key, :request_hash, "
                    ":deadline_at)"
                ),
                params,
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "23514"

    async with caller_transaction(session_factory, scope) as session:
        stored = await session.execute(
            text("SELECT count(*) FROM kernel_tasks.tasks WHERE task_id = :task_id"),
            {"task_id": command.task_id},
        )
        assert stored.scalar_one() == 0


@pytest.mark.parametrize("operation", ("acquire", "renew"))
@pytest.mark.parametrize("has_deadline", (False, True), ids=("no-deadline", "future-deadline"))
@pytest.mark.asyncio
async def test_sql_lease_seconds_null_is_rejected_without_writes(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    operation: str,
    has_deadline: bool,
) -> None:
    deadline_at = datetime.now(UTC) + timedelta(hours=2) if has_deadline else None
    command = replace(_task_command(caller_scope), deadline_at=deadline_at)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(command)
        before = task
        lease = None
        if operation == "renew":
            before = await repository.acquire(task.key, "raw-sql-owner", 30)
            assert before is not None
            lease = before.current_lease()

    parameters: dict[str, object] = {
        "tenant_id": caller_scope.tenant_id,
        "caller_id": caller_scope.caller_id,
        "task_id": task.task_id,
        "owner": "raw-sql-owner",
    }
    if lease is not None:
        parameters |= {
            "attempt": lease.attempt,
            "lease_epoch": lease.lease_epoch,
            "fencing_epoch": lease.fencing_epoch,
        }
    statement = (
        "SELECT * FROM kernel_tasks.acquire_task(:tenant_id, :caller_id, :task_id, :owner, NULL)"
        if operation == "acquire"
        else "SELECT * FROM kernel_tasks.renew_task("
        ":tenant_id, :caller_id, :task_id, :owner, :attempt, "
        ":lease_epoch, :fencing_epoch, NULL)"
    )
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(text(statement), parameters)
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"

    async with caller_transaction(session_factory, caller_scope) as session:
        after = await TaskRepository(session).get(task.key)
    assert after == before


@pytest.mark.parametrize("operation", ("acquire", "renew"))
@pytest.mark.parametrize("seconds", (1, 30, 0, -1, 3601))
@pytest.mark.asyncio
async def test_sql_lease_seconds_range_and_deadline_cap(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    operation: str,
    seconds: int,
) -> None:
    deadline_at = datetime.now(UTC) + timedelta(hours=2)
    command = replace(_task_command(caller_scope), deadline_at=deadline_at)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(command)
        before = task
        lease = None
        if operation == "renew":
            before = await repository.acquire(task.key, "raw-sql-owner", 30)
            assert before is not None
            lease = before.current_lease()

    parameters: dict[str, object] = {
        "tenant_id": caller_scope.tenant_id,
        "caller_id": caller_scope.caller_id,
        "task_id": task.task_id,
        "owner": "raw-sql-owner",
        "seconds": seconds,
    }
    if lease is not None:
        parameters |= {
            "attempt": lease.attempt,
            "lease_epoch": lease.lease_epoch,
            "fencing_epoch": lease.fencing_epoch,
        }
    statement = (
        "SELECT * FROM kernel_tasks.acquire_task("
        ":tenant_id, :caller_id, :task_id, :owner, :seconds)"
        if operation == "acquire"
        else "SELECT * FROM kernel_tasks.renew_task("
        ":tenant_id, :caller_id, :task_id, :owner, :attempt, "
        ":lease_epoch, :fencing_epoch, :seconds)"
    )
    if seconds in {1, 30}:
        async with caller_transaction(session_factory, caller_scope) as session:
            row = (await session.execute(text(statement), parameters)).mappings().one()
            assert row["status"] == "running"
            assert row["expires_at"] < deadline_at
            bounded = await session.scalar(
                text(
                    "SELECT expires_at <= clock_timestamp() + make_interval(secs => :seconds) "
                    "FROM kernel_tasks.tasks WHERE tenant_id = :tenant_id "
                    "AND caller_id = :caller_id AND task_id = :task_id"
                ),
                parameters,
            )
            assert bounded
        return

    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(text(statement), parameters)
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"
    async with caller_transaction(session_factory, caller_scope) as session:
        after = await TaskRepository(session).get(task.key)
    assert after == before
