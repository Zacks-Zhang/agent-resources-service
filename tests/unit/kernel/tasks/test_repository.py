from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

import pytest
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from ars.kernel.tasks.errors import (
    IdempotencyConflictError,
    InvalidAttemptStateError,
    InvalidTaskStateError,
    ResolutionConflictError,
    RevisionConflictError,
    ScopeViolationError,
    StaleLeaseError,
)
from ars.kernel.tasks.models import (
    AttemptState,
    Resolution,
    Task,
    TaskAttempt,
    TaskKey,
    TaskOutcome,
    TaskStatus,
)
from ars.kernel.tasks.repository import TaskRepository

from .test_models import DIGEST, KEY, NOW, TASK_ID, make_create, make_task

LEASE_SECONDS = 60
EXPECTED_REVISION = 2


def repository_for(session: FakeSession) -> TaskRepository:
    return TaskRepository(cast(AsyncSession, session))


class FakeResult:
    def __init__(self, row: dict[str, object] | None) -> None:
        self.row = row

    def mappings(self) -> FakeResult:
        return self

    def one_or_none(self) -> dict[str, object] | None:
        return self.row


class FakeSession:
    def __init__(self, results: list[object]) -> None:
        self.results = iter(results)
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.commit_count = 0

    async def execute(self, statement: object, params: dict[str, object]) -> FakeResult:
        sql = str(statement)
        self.calls.append((sql, params))
        result = next(self.results)
        if isinstance(result, Exception):
            raise result
        assert result is None or isinstance(result, dict)
        return FakeResult(result)

    async def commit(self) -> None:
        self.commit_count += 1


def task_row(task: Task) -> dict[str, object]:
    return dict(task.__dict__)


def attempt_row(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "tenant_id": KEY.tenant_id,
        "caller_id": KEY.caller_id,
        "task_id": TASK_ID,
        "attempt": 1,
        "request_hash": DIGEST,
        "provider_idempotency_key": f"ars:{TASK_ID}:1",
        "state": "PREPARED",
        "lease_owner": "worker-1",
        "lease_epoch": 1,
        "fencing_epoch": 1,
        "provider_request_id": None,
        "result_ref": None,
        "result_digest": None,
        "error_code": None,
        "error_digest": None,
        "created_at": NOW,
        "authorized_at": None,
        "completed_at": None,
        "recovered_at": None,
    }
    values.update(overrides)
    return values


def success() -> TaskOutcome:
    return TaskOutcome(TaskStatus.SUCCEEDED, "s3://result", DIGEST, provider_request_id="p-1")


@pytest.mark.asyncio
async def test_create_uses_authenticated_transaction_and_never_commits() -> None:
    session = FakeSession([task_row(make_task(status=TaskStatus.QUEUED))])

    task = await repository_for(session).create(make_create())

    assert task.key == KEY
    assert session.commit_count == 0
    assert len(session.calls) == 1
    assert "set_config" not in session.calls[0][0]
    assert "create_task" in session.calls[0][0]
    assert session.calls[0][1]["request_hash"] == DIGEST


@pytest.mark.asyncio
async def test_get_and_acquire_return_none_when_no_row_is_available() -> None:
    session = FakeSession([None, None])
    repository = repository_for(session)

    assert await repository.get(KEY) is None
    assert await repository.acquire(KEY, "worker-1") is None


@pytest.mark.asyncio
async def test_acquire_renew_and_cancel_return_current_task() -> None:
    task = make_task()
    session = FakeSession([task_row(task), task_row(task), task_row(task)])
    repository = repository_for(session)

    acquired = await repository.acquire(KEY, "worker-1", LEASE_SECONDS)
    renewed = await repository.renew(task.current_lease(), LEASE_SECONDS)
    cancelled = await repository.request_cancel(KEY, expected_revision=EXPECTED_REVISION)

    assert acquired == renewed == cancelled == task
    assert session.calls[0][1]["lease_seconds"] == LEASE_SECONDS
    assert session.calls[1][1]["lease_epoch"] == 1
    assert session.calls[2][1]["expected_revision"] == EXPECTED_REVISION


@pytest.mark.parametrize("owner", ["", " owner", "owner ", "\u00a0owner", "x" * 256])
@pytest.mark.asyncio
async def test_acquire_rejects_invalid_owner_without_sql(owner: str) -> None:
    session = FakeSession([None])

    with pytest.raises(ValueError, match="owner"):
        await repository_for(session).acquire(KEY, owner)

    assert session.calls == []


@pytest.mark.asyncio
async def test_prepare_authorize_and_recover_use_the_exact_lease() -> None:
    task = make_task()
    lease = task.current_lease()
    session = FakeSession(
        [
            attempt_row(),
            attempt_row(state="SEND_AUTHORIZED", authorized_at=NOW),
            attempt_row(state="OUTCOME_UNKNOWN", recovered_at=NOW),
        ]
    )
    repository = repository_for(session)

    prepared = await repository.prepare_attempt(lease)
    authorized = await repository.authorize_send(lease)
    recovered = await repository.recover_attempt(lease)

    assert prepared.state is AttemptState.PREPARED
    assert authorized.state is AttemptState.SEND_AUTHORIZED
    assert recovered is not None and recovered.state is AttemptState.OUTCOME_UNKNOWN
    for index in (0, 1, 2):
        sql, params = session.calls[index]
        assert "lease_epoch" in sql and "fencing_epoch" in sql
        assert params["attempt"] == 1 and params["fencing_epoch"] == 1


@pytest.mark.asyncio
async def test_complete_attempt_and_complete_return_persistent_records() -> None:
    task = make_task(status=TaskStatus.SUCCEEDED)
    session = FakeSession(
        [
            attempt_row(state="SUCCEEDED", result_ref="s3://result", result_digest=DIGEST),
            task_row(task),
        ]
    )
    repository = repository_for(session)

    attempt = await repository.complete_attempt(task.current_lease(), success())
    completed = await repository.complete(task.current_lease(), success())

    assert attempt.state is AttemptState.SUCCEEDED
    assert completed.status is TaskStatus.SUCCEEDED
    assert session.calls[0][1]["provider_request_id"] == "p-1"
    assert "complete_task" in session.calls[1][0]


@pytest.mark.asyncio
async def test_optional_commands_can_return_no_record() -> None:
    session = FakeSession([None, None, None])
    repository = repository_for(session)
    lease = make_task().current_lease()

    assert await repository.recover_attempt(lease) is None
    assert await repository.request_cancel(KEY, 2) is None
    assert await repository.resolve_unknown(KEY, Resolution(TaskStatus.FAILED, DIGEST)) is None


@pytest.mark.asyncio
async def test_resolution_is_converted_to_an_immutable_task_record() -> None:
    resolved = make_task(
        status=TaskStatus.OUTCOME_UNKNOWN,
        resolution_outcome="succeeded",
        resolution_evidence_digest=DIGEST,
        resolved_at=datetime.now(UTC),
    )
    session = FakeSession([task_row(resolved)])

    result = await repository_for(session).resolve_unknown(
        KEY, Resolution(TaskStatus.SUCCEEDED, DIGEST)
    )

    assert result is not None
    assert result.resolution_outcome is TaskStatus.SUCCEEDED


class FakeDatabaseError(Exception):
    def __init__(self, sqlstate: str) -> None:
        self.sqlstate = sqlstate


@pytest.mark.parametrize(
    ("sqlstate", "error_type"),
    [
        ("T0001", StaleLeaseError),
        ("T0002", IdempotencyConflictError),
        ("T0003", InvalidTaskStateError),
        ("T0005", InvalidAttemptStateError),
        ("T0006", ResolutionConflictError),
        ("T0007", ScopeViolationError),
        ("T0008", RevisionConflictError),
    ],
)
@pytest.mark.asyncio
async def test_database_errors_are_typed_without_leaking_database_details(
    sqlstate: str, error_type: type[Exception]
) -> None:
    wrapped = DBAPIError("private statement", {}, FakeDatabaseError(sqlstate))
    session = FakeSession([wrapped])

    with pytest.raises(error_type) as raised:
        await repository_for(session).get(KEY)

    assert "private statement" not in str(raised.value)


@pytest.mark.asyncio
async def test_unrecognized_database_errors_are_not_hidden() -> None:
    wrapped = DBAPIError("statement", {}, FakeDatabaseError("XX000"))
    session = FakeSession([wrapped])

    with pytest.raises(DBAPIError) as raised:
        await repository_for(session).get(KEY)

    assert raised.value is wrapped


@pytest.mark.parametrize("seconds", [0, -1, 3601])
@pytest.mark.asyncio
async def test_lease_duration_is_bounded_before_database_work(seconds: int) -> None:
    session = FakeSession([])
    repository = repository_for(session)

    with pytest.raises(ValueError, match="between 1 and 3600"):
        await repository.acquire(KEY, "worker-1", seconds)
    with pytest.raises(ValueError, match="between 1 and 3600"):
        await repository.renew(make_task().current_lease(), seconds)
    assert session.calls == []


def test_attempt_key_is_scoped() -> None:
    values = attempt_row()
    attempt = TaskAttempt(**cast(Any, values))

    assert attempt.key == TaskKey("tenant-1", "caller-1", UUID(str(TASK_ID)))


@pytest.mark.parametrize(
    "raw_seconds",
    [True, False, 1.0, 1.5, "1", "1.0", None, object()],
    ids=(
        "true",
        "false",
        "integral-float",
        "fractional-float",
        "integer-string",
        "decimal-string",
        "none",
        "object",
    ),
)
@pytest.mark.asyncio
async def test_lease_duration_requires_an_integer_before_database_work(
    raw_seconds: object,
) -> None:
    seconds = cast(int, raw_seconds)
    session = FakeSession([])
    repository = repository_for(session)

    with pytest.raises(ValueError, match="integer"):
        await repository.acquire(KEY, "worker-1", seconds)
    with pytest.raises(ValueError, match="integer"):
        await repository.renew(make_task().current_lease(), seconds)
    assert session.calls == []


@pytest.mark.parametrize("seconds", [1, 3600])
@pytest.mark.asyncio
async def test_lease_duration_accepts_integer_boundaries(seconds: int) -> None:
    task = make_task()
    session = FakeSession([None, task_row(task)])
    repository = repository_for(session)

    assert await repository.acquire(KEY, "worker-1", seconds) is None
    assert await repository.renew(task.current_lease(), seconds) == task
    assert [call[1]["lease_seconds"] for call in session.calls] == [seconds, seconds]
