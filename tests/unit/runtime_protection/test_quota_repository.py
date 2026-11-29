from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import pytest
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from ars.kernel.quota import (
    PartitionKey,
    QuotaCommand,
    QuotaConflictError,
    QuotaOutcome,
    QuotaRepository,
    QuotaState,
    QuotaUnavailableError,
)


class Mappings:
    def __init__(self, row: dict[str, Any]) -> None:
        self.row = row

    def one(self) -> dict[str, Any]:
        return self.row


class Result:
    def __init__(self, row: dict[str, Any]) -> None:
        self.row = row

    def mappings(self) -> Mappings:
        return Mappings(self.row)


class Session:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def execute(self, statement: Any, parameters: dict[str, Any]) -> Result:
        self.calls.append((str(statement), parameters))
        return Result(self.rows.pop(0))


class FailingSession:
    def __init__(self, sqlstate: str) -> None:
        self.sqlstate = sqlstate

    async def execute(self, statement: Any, parameters: dict[str, Any]) -> Result:
        original = DatabaseOriginal("Bearer raw-token secret-value")
        original.sqlstate = self.sqlstate
        raise DBAPIError("SELECT secret-value", parameters, original, False)


class DatabaseOriginal(RuntimeError):
    sqlstate = ""


def _scope() -> PartitionKey:
    return PartitionKey("tenant-1", "caller-1", "memory")


def _row(command: QuotaCommand, *, state: str = "reserved", outcome: Any = None) -> dict[str, Any]:
    return {
        "accepted": True,
        "request_id": command.request_id,
        "units": command.units,
        "state": state,
        "expires_at": datetime.now(UTC) + timedelta(seconds=command.lease_seconds),
        "outcome": outcome,
    }


@pytest.mark.asyncio
async def test_repository_reserve_reject_accept_settle_and_release() -> None:
    command = QuotaCommand(_scope(), uuid4(), 1, 2, 60, 30)
    session = Session(
        [
            {"accepted": False},
            _row(command),
            _row(command, state="outcome_unknown", outcome="outcome_unknown"),
            _row(command, state="released"),
        ]
    )
    repository = QuotaRepository(cast(AsyncSession, session))
    assert await repository.reserve(command) is None
    reservation = await repository.reserve(command)
    assert reservation is not None
    assert reservation.state is QuotaState.RESERVED
    settled = await repository.settle(reservation, QuotaOutcome.OUTCOME_UNKNOWN)
    assert settled.state is QuotaState.OUTCOME_UNKNOWN
    assert settled.outcome is QuotaOutcome.OUTCOME_UNKNOWN
    released = await repository.release(reservation)
    assert released.state is QuotaState.RELEASED
    expected_calls = 4
    assert len(session.calls) == expected_calls


@pytest.mark.asyncio
async def test_repository_rejects_invalid_expiry_from_database() -> None:
    command = QuotaCommand(_scope(), uuid4(), 1, 2, 60, 30)
    row = _row(command)
    row["expires_at"] = "not-a-timestamp"
    repository = QuotaRepository(cast(AsyncSession, Session([row])))
    with pytest.raises(TypeError, match="invalid expiry"):
        await repository.reserve(command)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sqlstate", "expected"),
    (("Q0001", QuotaConflictError), ("XX000", QuotaUnavailableError)),
)
async def test_repository_maps_database_errors_without_messages(
    sqlstate: str, expected: type[Exception]
) -> None:
    command = QuotaCommand(_scope(), uuid4(), 1, 2, 60, 30)
    repository = QuotaRepository(cast(AsyncSession, FailingSession(sqlstate)))
    with pytest.raises(expected) as captured:
        await repository.reserve(command)
    assert str(captured.value) in {"quota_conflict", "quota_unavailable"}
    assert captured.value.__cause__ is None
