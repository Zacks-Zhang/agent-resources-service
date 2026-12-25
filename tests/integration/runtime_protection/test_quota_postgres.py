from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.quota import (
    PartitionKey,
    QuotaCommand,
    QuotaConflictError,
    QuotaOutcome,
    QuotaRepository,
    QuotaReservation,
    QuotaState,
)


def _key() -> PartitionKey:
    suffix = uuid4().hex
    return PartitionKey(f"tenant-{suffix}", f"caller-{suffix}", "model")


async def _set_scope(session: AsyncSession, key: PartitionKey) -> None:
    await session.execute(
        text("SELECT set_config('app.tenant_id', :value, true)"), {"value": key.tenant_id}
    )
    await session.execute(
        text("SELECT set_config('app.caller_id', :value, true)"), {"value": key.caller_id}
    )


async def _reserve(
    factory: async_sessionmaker[AsyncSession], command: QuotaCommand
) -> QuotaReservation | None:
    async with factory() as session, session.begin():
        await _set_scope(session, command.partition)
        return await QuotaRepository(session).reserve(command)


@pytest.mark.asyncio
async def test_concurrent_workers_share_one_authoritative_window(quota_factory) -> None:
    key = _key()
    window_seconds = 60
    safety_margin_seconds = 5.0
    remaining_seconds = window_seconds - time.time() % window_seconds
    if remaining_seconds < safety_margin_seconds:
        await asyncio.sleep(remaining_seconds)
    commands = [QuotaCommand(key, uuid4(), 1, 7, window_seconds, 30) for _ in range(32)]
    results = await asyncio.gather(*(_reserve(quota_factory, item) for item in commands))
    expected_winners = 7
    assert sum(result is not None for result in results) == expected_winners


@pytest.mark.asyncio
async def test_units_above_int4_cross_the_database_boundary(quota_factory) -> None:
    key = _key()
    large_units = 2**31
    command = QuotaCommand(key, uuid4(), large_units, large_units, 60, 30)
    reservation = await _reserve(quota_factory, command)
    assert reservation is not None
    assert reservation.units == large_units
    async with quota_factory() as session, session.begin():
        await _set_scope(session, key)
        released = await QuotaRepository(session).release(reservation)
    assert released.state is QuotaState.RELEASED


@pytest.mark.asyncio
async def test_quota_limit_at_bigint_max_rejects_without_overflow(quota_factory) -> None:
    key = _key()
    maximum = 2**63 - 1
    first = QuotaCommand(key, uuid4(), maximum, maximum, 60, 30)
    assert await _reserve(quota_factory, first) is not None
    overflow = QuotaCommand(key, uuid4(), 1, maximum, 60, 30)
    assert await _reserve(quota_factory, overflow) is None


@pytest.mark.asyncio
async def test_concurrent_duplicate_request_is_idempotent(
    quota_factory, quota_admin_factory
) -> None:
    key = _key()
    command = QuotaCommand(key, uuid4(), 1, 2, 60, 30)
    workers = 16
    results = await asyncio.gather(*(_reserve(quota_factory, command) for _ in range(workers)))
    assert all(result is not None for result in results)
    assert {result.request_id for result in results if result is not None} == {command.request_id}
    async with quota_admin_factory() as session, session.begin():
        await _set_scope(session, key)
        count = await session.scalar(
            text(
                "SELECT count(*) FROM kernel_quota.quota_reservations "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": key.tenant_id, "caller_id": key.caller_id},
        )
    expected_count = 1
    assert count == expected_count


@pytest.mark.asyncio
async def test_replay_waits_for_concurrent_terminal_settlement(quota_factory) -> None:
    key = _key()
    command = QuotaCommand(key, uuid4(), 1, 2, 60, 30)
    reservation = await _reserve(quota_factory, command)
    assert reservation is not None
    settle_started = asyncio.Event()
    allow_commit = asyncio.Event()

    async def settle_without_committing() -> None:
        async with quota_factory() as session, session.begin():
            await _set_scope(session, key)
            await QuotaRepository(session).settle(reservation, QuotaOutcome.SUCCEEDED)
            settle_started.set()
            await allow_commit.wait()

    async def replay() -> QuotaReservation | None:
        async with quota_factory() as session, session.begin():
            await _set_scope(session, key)
            return await QuotaRepository(session).reserve(command)

    settling = asyncio.create_task(settle_without_committing())
    await settle_started.wait()
    replaying = asyncio.create_task(replay())
    try:
        await asyncio.sleep(0.05)
        completed_early = replaying.done()
    finally:
        allow_commit.set()
        await settling
    assert not completed_early
    with pytest.raises(QuotaConflictError):
        await replaying


@pytest.mark.asyncio
async def test_window_length_change_is_rejected_while_series_is_active(quota_factory) -> None:
    key = _key()
    first = QuotaCommand(key, uuid4(), 1, 2, 60, 30)
    assert await _reserve(quota_factory, first) is not None
    changed_window = QuotaCommand(key, uuid4(), 1, 2, 120, 30)
    with pytest.raises(QuotaConflictError):
        await _reserve(quota_factory, changed_window)


@pytest.mark.asyncio
async def test_new_series_cannot_overlap_recent_finer_window(quota_factory) -> None:
    loop = asyncio.get_running_loop()
    phase_limit = 0.2
    while time.time() % 2 > phase_limit:
        await asyncio.sleep(phase_limit / 10)
    key = _key()
    finer = QuotaCommand(key, uuid4(), 1, 2, 1, 30)
    assert await _reserve(quota_factory, finer) is not None
    await asyncio.sleep(1.05)
    overlapping = QuotaCommand(key, uuid4(), 1, 2, 2, 30)
    started = loop.time()
    maximum_reject_elapsed = 1.0
    with pytest.raises(QuotaConflictError):
        await _reserve(quota_factory, overlapping)
    assert loop.time() - started < maximum_reject_elapsed


@pytest.mark.asyncio
async def test_latest_window_policy_lookup_uses_partition_index(
    quota_admin_factory,
) -> None:
    key = _key()
    async with quota_admin_factory() as session, session.begin():
        await _set_scope(session, key)
        await session.execute(text("SET LOCAL enable_seqscan = off"))
        plan_rows = await session.execute(
            text(
                """EXPLAIN
                SELECT window_start, window_seconds
                FROM kernel_quota.quota_windows
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                  AND domain = :domain
                ORDER BY window_start DESC
                LIMIT 1"""
            ),
            {"tenant_id": key.tenant_id, "caller_id": key.caller_id, "domain": key.domain},
        )
        plan = "\n".join(str(row[0]) for row in plan_rows)
    assert "quota_windows_partition_latest_idx" in str(plan)


@pytest.mark.asyncio
async def test_reservation_time_starts_after_partition_lock_wait(quota_factory) -> None:
    key = _key()
    holder_started = asyncio.Event()
    release_holder = asyncio.Event()
    waiter_started = asyncio.Event()
    holder_command = QuotaCommand(key, uuid4(), 1, 4, 60, 5)
    waiter_command = QuotaCommand(key, uuid4(), 1, 4, 60, 1)

    async def hold_partition() -> None:
        async with quota_factory() as session, session.begin():
            await _set_scope(session, key)
            assert await QuotaRepository(session).reserve(holder_command) is not None
            holder_started.set()
            await release_holder.wait()

    async def wait_for_partition() -> QuotaReservation | None:
        waiter_started.set()
        return await _reserve(quota_factory, waiter_command)

    holding = asyncio.create_task(hold_partition())
    await holder_started.wait()
    waiting = asyncio.create_task(wait_for_partition())
    await waiter_started.wait()
    try:
        await asyncio.sleep(1.1)
    finally:
        release_holder.set()
        await holding
    reservation = await waiting
    assert reservation is not None
    minimum_remaining = 0.8
    assert (reservation.expires_at - datetime.now(UTC)).total_seconds() > minimum_remaining


@pytest.mark.asyncio
async def test_commit_is_idempotent_and_conflicts_fail_closed(quota_factory) -> None:
    key = _key()
    command = QuotaCommand(key, uuid4(), 1, 2, 60, 30)
    reservation = await _reserve(quota_factory, command)
    assert reservation is not None

    async with quota_factory() as session, session.begin():
        await _set_scope(session, key)
        repository = QuotaRepository(session)
        first = await repository.settle(reservation, QuotaOutcome.SUCCEEDED)
        second = await repository.settle(reservation, QuotaOutcome.SUCCEEDED)
        assert first.state is QuotaState.COMMITTED
        assert second.state is QuotaState.COMMITTED

    with pytest.raises(QuotaConflictError):
        await _reserve(quota_factory, command)

    conflicting = QuotaCommand(key, command.request_id, 2, 2, 60, 30)
    with pytest.raises(QuotaConflictError):
        await _reserve(quota_factory, conflicting)


@pytest.mark.asyncio
async def test_release_is_idempotent_and_restores_capacity(quota_factory) -> None:
    key = _key()
    first = QuotaCommand(key, uuid4(), 1, 1, 60, 30)
    reservation = await _reserve(quota_factory, first)
    assert reservation is not None
    async with quota_factory() as session, session.begin():
        await _set_scope(session, key)
        repository = QuotaRepository(session)
        released = await repository.release(reservation)
        replayed = await repository.release(reservation)
        assert released.state is QuotaState.RELEASED
        assert replayed.state is QuotaState.RELEASED

    with pytest.raises(QuotaConflictError):
        await _reserve(quota_factory, first)
    second = QuotaCommand(key, uuid4(), 1, 1, 60, 30)
    assert await _reserve(quota_factory, second) is not None


@pytest.mark.asyncio
async def test_outcome_unknown_is_billable_and_not_success(quota_factory) -> None:
    key = _key()
    command = QuotaCommand(key, uuid4(), 1, 1, 60, 30)
    reservation = await _reserve(quota_factory, command)
    assert reservation is not None
    async with quota_factory() as session, session.begin():
        await _set_scope(session, key)
        settled = await QuotaRepository(session).settle(reservation, QuotaOutcome.OUTCOME_UNKNOWN)
        assert settled.state is QuotaState.OUTCOME_UNKNOWN
        assert settled.outcome is QuotaOutcome.OUTCOME_UNKNOWN

    with pytest.raises(QuotaConflictError):
        await _reserve(quota_factory, command)
    assert await _reserve(quota_factory, QuotaCommand(key, uuid4(), 1, 1, 60, 30)) is None


@pytest.mark.asyncio
async def test_scope_mismatch_and_direct_table_access_fail_closed(quota_factory) -> None:
    key = _key()
    command = QuotaCommand(key, uuid4(), 1, 1, 60, 30)
    async with quota_factory() as session, session.begin():
        await _set_scope(session, PartitionKey("other-tenant", "other-caller", "model"))
        with pytest.raises(QuotaConflictError):
            await QuotaRepository(session).reserve(command)

    async with quota_factory() as session:
        with pytest.raises(DBAPIError):
            await session.execute(text("SELECT * FROM kernel_quota.quota_charges"))
