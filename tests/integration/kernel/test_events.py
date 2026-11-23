from __future__ import annotations

import asyncio
from dataclasses import replace
from typing import cast

import pytest
from integration.kernel.kernel_steps import (
    aggregate_for,
    ensure_projection,
    event_draft,
    projection_count,
    projection_for,
)
from integration.kernel.runtime import caller_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.events import (
    ConsumerRepository,
    DeliveryStatus,
    EventLogRepository,
    OutboxRepository,
    ReplayIntegrityError,
    ResyncRequiredError,
    StalePublisherError,
)


async def _append_events(factory, scope, count: int = 2):
    aggregate = aggregate_for(scope)
    async with caller_transaction(factory, scope) as session:
        repository = EventLogRepository(session)
        events = [
            await repository.append(event_draft(aggregate, f"event-{index}"))
            for index in range(1, count + 1)
        ]
    return aggregate, events


@pytest.mark.asyncio
async def test_gap_replay_and_lost_ack_apply_exactly_once(
    kernel_postgres, session_factory, caller_scope
) -> None:
    await ensure_projection(kernel_postgres)
    aggregate, events = await _append_events(session_factory, caller_scope)
    consumer = "projection-worker"

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = ConsumerRepository(session, consumer)
        result = await repository.deliver(events[1], projection_for(consumer))
        assert result.status is DeliveryStatus.GAP
        assert result.last_applied_seq == 0
        assert await repository.cursor_seq(aggregate) == 0
        assert await repository.pending_gap(aggregate) == events[1].aggregate_seq
        assert await projection_count(session, consumer) == 0
        inbox = await session.execute(text("SELECT count(*) FROM kernel_events.consumer_inbox"))
        assert inbox.scalar_one() == 0

    async with caller_transaction(session_factory, caller_scope) as session:
        replayed = await EventLogRepository(session).replay(aggregate, after_seq=0)
        results = await ConsumerRepository(session, consumer).recover(
            replayed, projection_for(consumer)
        )
        assert [result.status for result in results] == [
            DeliveryStatus.APPLIED,
            DeliveryStatus.APPLIED,
        ]
        assert await ConsumerRepository(session, consumer).cursor_seq(aggregate) == len(events)
        assert await ConsumerRepository(session, consumer).pending_gap(aggregate) is None
        assert await projection_count(session, consumer) == len(events)

    # The first delivery committed, but its acknowledgement was lost and event 1 is retried.
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = ConsumerRepository(session, consumer)
        duplicate = await repository.deliver(events[0], projection_for(consumer))
        assert duplicate.status is DeliveryStatus.DUPLICATE
        assert duplicate.last_applied_seq == len(events)
        assert await projection_count(session, consumer) == len(events)
        inbox = await session.execute(text("SELECT count(*) FROM kernel_events.consumer_inbox"))
        assert inbox.scalar_one() == len(events)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["payload", "event_id"])
async def test_conflicting_redelivery_pauses_stream_without_second_effect(
    kernel_postgres, session_factory, caller_scope, change: str
) -> None:
    await ensure_projection(kernel_postgres)
    aggregate, events = await _append_events(session_factory, caller_scope)
    consumer = f"conflict-{change}"
    async with caller_transaction(session_factory, caller_scope) as session:
        applied = await ConsumerRepository(session, consumer).deliver(
            events[0], projection_for(consumer)
        )
        assert applied.status is DeliveryStatus.APPLIED

    if change == "payload":
        changed = event_draft(aggregate, events[0].event_id, {"tampered": True})
        conflicting = replace(events[0], payload=changed.payload, payload_hash=changed.payload_hash)
    else:
        conflicting = replace(events[0], event_id="event-id-reused-at-same-seq")

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = ConsumerRepository(session, consumer)
        conflict = await repository.deliver(conflicting, projection_for(consumer))
        assert conflict.status is DeliveryStatus.INTEGRITY_CONFLICT
        assert conflict.last_applied_seq == 1
        assert await projection_count(session, consumer) == 1
        paused = await session.execute(
            text("SELECT reason_code FROM kernel_events.consumer_conflicts")
        )
        assert paused.scalar_one() == "event_identity_mismatch"
        subsequent = await repository.deliver(events[1], projection_for(consumer))
        assert subsequent.status is DeliveryStatus.INTEGRITY_CONFLICT
        assert await projection_count(session, consumer) == 1


@pytest.mark.asyncio
async def test_projection_failure_rolls_back_cursor_inbox_and_effect(
    kernel_postgres, session_factory, caller_scope
) -> None:
    await ensure_projection(kernel_postgres)
    aggregate, events = await _append_events(session_factory, caller_scope, count=1)
    consumer = "failing-projection"

    async def fail_after_write(session, event) -> None:
        await projection_for(consumer)(session, event)
        raise RuntimeError("injected projection failure")

    with pytest.raises(RuntimeError, match="injected projection failure"):
        async with caller_transaction(session_factory, caller_scope) as session:
            await ConsumerRepository(session, consumer).deliver(events[0], fail_after_write)

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = ConsumerRepository(session, consumer)
        assert await repository.cursor_seq(aggregate) is None
        assert await projection_count(session, consumer) == 0
        inbox = await session.execute(text("SELECT count(*) FROM kernel_events.consumer_inbox"))
        assert inbox.scalar_one() == 0
        recovered = await repository.deliver(events[0], projection_for(consumer))
        assert recovered.status is DeliveryStatus.APPLIED
        assert await projection_count(session, consumer) == 1


@pytest.mark.asyncio
async def test_two_connections_serialize_consumer_and_ack_retry_is_duplicate(
    kernel_postgres, session_factory, caller_scope
) -> None:
    await ensure_projection(kernel_postgres)
    aggregate, events = await _append_events(session_factory, caller_scope, count=1)
    consumer = "shared-durable-consumer"

    async def deliver() -> DeliveryStatus:
        async with caller_transaction(session_factory, caller_scope) as session:
            result = await ConsumerRepository(session, consumer).deliver(
                events[0], projection_for(consumer)
            )
            await asyncio.sleep(0.05)
            return result.status

    statuses = await asyncio.gather(deliver(), deliver())
    assert sorted(statuses) == [DeliveryStatus.APPLIED, DeliveryStatus.DUPLICATE]
    async with caller_transaction(session_factory, caller_scope) as session:
        assert await ConsumerRepository(session, consumer).cursor_seq(aggregate) == 1
        assert await projection_count(session, consumer) == 1


@pytest.mark.asyncio
async def test_outbox_ack_loss_recovers_same_event_and_stale_marker_is_fenced(
    session_factory, caller_scope
) -> None:
    aggregate, events = await _append_events(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        first = await OutboxRepository(session).claim(aggregate, "publisher-a", 1)
        assert first is not None
        assert first.event.event_id == events[0].event_id
        assert first.epoch == 1
        assert await OutboxRepository(session).claim(aggregate, "publisher-b", 1) is None

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        successor = await OutboxRepository(session).claim(aggregate, "publisher-b", 30)
        assert successor is not None
        assert successor.event.event_id == first.event.event_id
        assert successor.epoch == first.epoch + 1

    with pytest.raises(StalePublisherError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await OutboxRepository(session).mark_published(first)

    async with caller_transaction(session_factory, caller_scope) as session:
        await OutboxRepository(session).mark_published(successor)
        following = await OutboxRepository(session).claim(aggregate, "publisher-b", 30)
        assert following is not None
        assert following.event.event_id == events[1].event_id
        marker = await session.execute(
            text(
                "SELECT lease_owner, lease_epoch, published_at IS NOT NULL "
                "FROM kernel_events.outbox_publications WHERE event_id = :event_id"
            ),
            {"event_id": events[0].event_id},
        )
        assert marker.one() == ("publisher-b", 2, True)


@pytest.mark.asyncio
async def test_replay_rejects_missing_start_and_middle_sequences(
    kernel_postgres, session_factory, caller_scope
) -> None:
    aggregate, events = await _append_events(session_factory, caller_scope, count=3)
    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "DELETE FROM kernel_events.outbox_publications "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id "
                    "AND aggregate_seq = 2"
                ),
                {"tenant_id": caller_scope.tenant_id, "caller_id": caller_scope.caller_id},
            )
            await connection.execute(
                text(
                    "DELETE FROM kernel_events.domain_events "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id "
                    "AND aggregate_seq = 2"
                ),
                {"tenant_id": caller_scope.tenant_id, "caller_id": caller_scope.caller_id},
            )
    finally:
        await engine.dispose()

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = EventLogRepository(session)
        with pytest.raises(ReplayIntegrityError):
            await repository.replay(aggregate, after_seq=0)
        with pytest.raises(ResyncRequiredError):
            await repository.replay(aggregate, after_seq=1)
        head = await repository.head(aggregate)
        assert head is not None
        assert head[0] == len(events)
        assert events[1].aggregate_seq == events[0].aggregate_seq + 1


class ReplayCommitBarrier:
    def __init__(self, session, entered, release, statements) -> None:
        self.session = session
        self.entered = entered
        self.release = release
        self.statements = statements

    async def execute(self, statement, parameters):
        result = await self.session.execute(statement, parameters)
        sql = str(statement)
        self.statements.append(sql)
        if "aggregate_seq > :after_seq" in sql:
            self.entered.set()
            await self.release.wait()
        return result


async def _replay_paused_after_batch(factory, scope, aggregate, after_seq, barrier):
    async with caller_transaction(factory, scope) as session:
        isolation = await session.scalar(text("SHOW transaction_isolation"))
        assert isolation == "read committed"
        paused = ReplayCommitBarrier(session, barrier[0], barrier[1], barrier[2])
        repository = EventLogRepository(cast(AsyncSession, paused))
        return await repository.replay(aggregate, after_seq=after_seq)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("after_seq", "initial_events"), [(1, 1), (0, 0)], ids=("healthy-tail", "first-event")
)
async def test_replay_empty_batch_and_head_use_one_statement_snapshot(
    kernel_postgres, session_factory, caller_scope, after_seq: int, initial_events: int
) -> None:
    aggregate, _ = await _append_events(session_factory, caller_scope, count=initial_events)
    entered = asyncio.Event()
    release = asyncio.Event()
    statements = []
    replay = asyncio.create_task(
        _replay_paused_after_batch(
            session_factory,
            caller_scope,
            aggregate,
            after_seq,
            (entered, release, statements),
        )
    )
    try:
        await asyncio.wait_for(entered.wait(), timeout=15)
        async with caller_transaction(session_factory, caller_scope) as session:
            appended = await EventLogRepository(session).append(
                event_draft(aggregate, f"concurrent-replay-{after_seq}")
            )
            assert appended.aggregate_seq == initial_events + 1
        release.set()
        replayed = await asyncio.wait_for(replay, timeout=15)
    finally:
        release.set()
        if not replay.done():
            replay.cancel()
            await asyncio.gather(replay, return_exceptions=True)

    assert replayed == []
    assert len(statements) == 1
    async with caller_transaction(session_factory, caller_scope) as session:
        following = await EventLogRepository(session).replay(aggregate, after_seq=after_seq)
    assert [event.event_id for event in following] == [appended.event_id]
