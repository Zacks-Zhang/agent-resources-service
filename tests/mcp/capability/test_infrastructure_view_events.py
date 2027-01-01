"""能力视图发布事件中继与事件日志 replay（真实 PostgreSQL）。"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest
from bdd_support import FakeDiscovery, binding, discovered, make_stack
from mcp.capability.infrastructure_support import OTHER_SCOPE, SCOPE
from mcp.capability.runtime import McpPostgres, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.mcp.infrastructure import (
    CapabilityViewEventConsumer,
    CapabilityViewEventLog,
    CapabilityViewEventRelay,
)
from ars.kernel.events import (
    KERNEL_CONSUMER_TABLES,
    Aggregate,
    ConsumerTables,
    DeliveryStatus,
    Publication,
    ReplayIntegrityError,
    ResyncRequiredError,
    StalePublisherError,
    StoredEvent,
)
from ars.kernel.events.consumer import Projection, consumer_parameters
from ars.kernel.events.models import digest

AGGREGATE = Aggregate("mcp", "tenant-1", "caller-a", "ws-1")
SECOND_SEQ = 2
SECOND_EPOCH = 2
CONSUMER = "consumer-a"
CURSORS = "capability_view_event_cursors"
INBOX = "capability_view_event_inbox"
GAPS = "capability_view_event_gaps"
CONFLICTS = "capability_view_event_conflicts"
_CONSUMER_TABLES = (CURSORS, INBOX, GAPS, CONFLICTS)


def _scope_parameters() -> dict[str, str]:
    return {
        "tenant_id": SCOPE.tenant_id,
        "caller_id": SCOPE.caller_id,
        "aggregate_id": SCOPE.workspace_id,
    }


async def _publish(mcp_postgres: McpPostgres, *, times: int = 1) -> Any:
    stack = make_stack(SCOPE, mcp_postgres.app_factory)
    await stack.seed_workspace([binding()])
    await stack.seed_key("key-1")
    stack.discovery = FakeDiscovery((discovered(),))
    for _ in range(times):
        await stack.refresh()
    return stack


async def _fetch_row(mcp_postgres: McpPostgres, aggregate_seq: int) -> Mapping[str, Any]:
    async with mcp_postgres.admin_engine.connect() as connection:
        result = await connection.execute(
            text(
                """
                SELECT lease_owner, lease_epoch, published_at, payload_hash, event_id
                FROM mcp.capability_view_events
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id AND aggregate_seq = :aggregate_seq
                """
            ),
            _scope_parameters() | {"aggregate_seq": aggregate_seq},
        )
        return dict(result.mappings().one())


async def _execute(
    mcp_postgres: McpPostgres, statement: str, parameters: Mapping[str, Any]
) -> None:
    async with mcp_postgres.admin_engine.begin() as connection:
        await connection.execute(text(statement), parameters)


@pytest.mark.asyncio
async def test_relay_claims_unpublished_event_with_fenced_lease(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    await _publish(mcp_postgres, times=2)
    relay = CapabilityViewEventRelay(mcp_postgres.app_factory)

    publication = await relay.claim(SCOPE, owner="relay-a", lease_seconds=30)

    assert publication is not None
    assert publication.event.aggregate == AGGREGATE
    assert publication.event.aggregate_seq == 1
    row = await _fetch_row(mcp_postgres, 1)
    assert publication.event.payload_hash == row["payload_hash"]
    assert publication.owner == "relay-a"
    assert publication.epoch == 1
    assert publication.expires_at.tzinfo is not None
    assert row["lease_owner"] == "relay-a"
    assert row["lease_epoch"] == 1
    assert row["published_at"] is None


@pytest.mark.asyncio
async def test_second_claim_returns_other_event_then_none_until_release(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    await _publish(mcp_postgres, times=2)
    relay = CapabilityViewEventRelay(mcp_postgres.app_factory)

    first = await relay.claim(SCOPE, owner="relay-a", lease_seconds=30)
    assert first is not None and first.event.aggregate_seq == 1
    await relay.mark_published(first)

    second = await relay.claim(SCOPE, owner="relay-a", lease_seconds=30)
    assert second is not None and second.event.aggregate_seq == SECOND_SEQ
    assert await relay.claim(SCOPE, owner="relay-a", lease_seconds=30) is None
    await relay.mark_published(second)
    assert await relay.claim(SCOPE, owner="relay-a", lease_seconds=30) is None

    row = await _fetch_row(mcp_postgres, 2)
    assert row["published_at"] is not None


@pytest.mark.asyncio
async def test_mark_published_rejects_stale_owner_or_epoch(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    await _publish(mcp_postgres, times=1)
    relay = CapabilityViewEventRelay(mcp_postgres.app_factory)
    publication = await relay.claim(SCOPE, owner="relay-a", lease_seconds=30)
    assert publication is not None
    wrong_owner = Publication(
        event=publication.event,
        owner="relay-b",
        epoch=publication.epoch,
        expires_at=publication.expires_at,
    )
    wrong_epoch = Publication(
        event=publication.event,
        owner=publication.owner,
        epoch=publication.epoch + 1,
        expires_at=publication.expires_at,
    )

    for stale in (wrong_owner, wrong_epoch):
        with pytest.raises(StalePublisherError):
            await relay.mark_published(stale)

    row = await _fetch_row(mcp_postgres, 1)
    assert row["published_at"] is None


@pytest.mark.asyncio
async def test_expired_lease_is_reclaimed_with_new_epoch_and_stale_owner_fenced(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    await _publish(mcp_postgres, times=1)
    relay = CapabilityViewEventRelay(mcp_postgres.app_factory)
    original = await relay.claim(SCOPE, owner="relay-a", lease_seconds=1)
    assert original is not None
    await asyncio.sleep(1.1)

    reclaimed = await relay.claim(SCOPE, owner="relay-b", lease_seconds=30)

    assert reclaimed is not None
    assert reclaimed.event.event_id == original.event.event_id
    assert reclaimed.event.aggregate_seq == 1
    assert reclaimed.epoch == SECOND_EPOCH
    assert reclaimed.owner == "relay-b"
    with pytest.raises(StalePublisherError):
        await relay.mark_published(original)
    await relay.mark_published(reclaimed)
    row = await _fetch_row(mcp_postgres, 1)
    assert row["published_at"] is not None


@pytest.mark.parametrize(
    ("owner", "lease_seconds"),
    [
        ("", 30),
        ("bad id", 30),
        ("relay-a", 0),
        ("relay-a", -1),
        ("relay-a", 3601),
        ("relay-a", True),
    ],
)
@pytest.mark.asyncio
async def test_claim_validates_owner_and_lease_seconds(
    mcp_postgres: McpPostgres, owner: str, lease_seconds: int
) -> None:
    relay = CapabilityViewEventRelay(mcp_postgres.app_factory)

    with pytest.raises(ValueError):
        await relay.claim(SCOPE, owner=owner, lease_seconds=lease_seconds)


@pytest.mark.asyncio
async def test_replay_returns_contiguous_events_with_validated_payload_hash(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    stack = await _publish(mcp_postgres, times=2)
    log = CapabilityViewEventLog(mcp_postgres.app_factory)

    events = await log.replay(SCOPE, after_seq=0, limit=10)

    assert [event.aggregate_seq for event in events] == [1, 2]
    assert all(isinstance(event, StoredEvent) for event in events)
    assert all(event.aggregate == AGGREGATE for event in events)
    assert [item.aggregate_seq for item in await log.replay(SCOPE, after_seq=1, limit=10)] == [2]
    assert await log.replay(SCOPE, after_seq=2, limit=10) == ()
    assert [item.aggregate_seq for item in await log.replay(SCOPE, after_seq=0, limit=1)] == [1]
    head = await stack.head()
    assert head is not None
    assert events[0].payload["workspace_id"] == "ws-1"
    assert (
        events[0].payload["head_epoch"],
        events[0].payload["snapshot_revision"],
        events[0].payload["overlay_revision"],
    ) == (1, 1, 1)
    latest = events[-1].payload
    assert latest["workspace_id"] == head.workspace_id
    assert latest["head_epoch"] == head.head_epoch
    assert latest["snapshot_revision"] == head.snapshot_revision
    assert latest["overlay_revision"] == head.overlay_revision


@pytest.mark.asyncio
async def test_replay_rejects_tampered_payload_hash_or_gap(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    await _publish(mcp_postgres, times=2)
    log = CapabilityViewEventLog(mcp_postgres.app_factory)
    original_hash = (await _fetch_row(mcp_postgres, 2))["payload_hash"]
    seq_parameters = _scope_parameters() | {"aggregate_seq": 2}

    await _execute(
        mcp_postgres,
        """
        UPDATE mcp.capability_view_events
        SET payload_hash = 'sha256:' || repeat('a', 64)
        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
          AND aggregate_id = :aggregate_id AND aggregate_seq = :aggregate_seq
        """,
        seq_parameters,
    )
    with pytest.raises((ValueError, ReplayIntegrityError)):
        await log.replay(SCOPE, after_seq=0, limit=10)

    await _execute(
        mcp_postgres,
        """
        UPDATE mcp.capability_view_events
        SET payload_hash = :payload_hash
        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
          AND aggregate_id = :aggregate_id AND aggregate_seq = :aggregate_seq
        """,
        seq_parameters | {"payload_hash": original_hash},
    )
    await _execute(
        mcp_postgres,
        """
        DELETE FROM mcp.capability_view_events
        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
          AND aggregate_id = :aggregate_id AND aggregate_seq = 1
        """,
        _scope_parameters(),
    )
    with pytest.raises((ResyncRequiredError, ReplayIntegrityError)):
        await log.replay(SCOPE, after_seq=0, limit=10)
    assert [item.aggregate_seq for item in await log.replay(SCOPE, after_seq=1, limit=10)] == [2]


@pytest.mark.parametrize(
    ("after_seq", "limit"),
    [(-1, 100), (True, 100), (0, 0), (0, 1001)],
)
@pytest.mark.asyncio
async def test_replay_validates_inputs(
    mcp_postgres: McpPostgres, after_seq: int, limit: int
) -> None:
    log = CapabilityViewEventLog(mcp_postgres.app_factory)

    with pytest.raises(ValueError):
        await log.replay(SCOPE, after_seq=after_seq, limit=limit)


def _collect(applied: list[int]) -> Projection:
    async def apply(_session: AsyncSession, event: StoredEvent) -> None:
        applied.append(event.aggregate_seq)

    return apply


async def _consumer_events(mcp_postgres: McpPostgres, *, times: int = 1) -> tuple[StoredEvent, ...]:
    await _publish(mcp_postgres, times=times)
    log = CapabilityViewEventLog(mcp_postgres.app_factory)
    return await log.replay(SCOPE, after_seq=0, limit=10)


async def _rows(mcp_postgres: McpPostgres, statement: str, **parameters: Any) -> list[Any]:
    async with mcp_postgres.admin_engine.connect() as connection:
        result = await connection.execute(text(statement), parameters)
        return list(result.mappings())


async def _table_count(mcp_postgres: McpPostgres, table: str, **filters: str) -> int:
    clause = " AND ".join(f"{name} = :{name}" for name in filters) or "TRUE"
    rows = await _rows(
        mcp_postgres, f"SELECT count(*) AS total FROM mcp.{table} WHERE {clause}", **filters
    )
    return int(rows[0]["total"])


async def _scoped_counts(mcp_postgres: McpPostgres, scope: Any) -> dict[str, int]:
    async with caller_transaction(mcp_postgres.app_factory, scope) as session:
        return {
            table: int(await session.scalar(text(f"SELECT count(*) FROM mcp.{table}")))
            for table in _CONSUMER_TABLES
        }


async def _insert_inbox_row(
    session: AsyncSession, event: StoredEvent, consumer: str, **changes: Any
) -> None:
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
        text(f"INSERT INTO mcp.capability_view_event_inbox ({columns}) VALUES ({values})"),
        parameters,
    )


@pytest.mark.parametrize(
    "bad",
    [
        "kernel_events.x; DROP TABLE y",
        "consumer_cursors",
        "Kernel_Events.consumer_cursors",
        "",
        "kernel_events.consumer_cursors ",
    ],
)
def test_consumer_tables_reject_unsafe_identifiers(bad: str) -> None:
    valid = (
        "kernel_events.consumer_cursors",
        "kernel_events.consumer_inbox",
        "kernel_events.consumer_gaps",
        "kernel_events.consumer_conflicts",
    )
    for index in range(len(valid)):
        values = (*valid[:index], bad, *valid[index + 1 :])
        with pytest.raises(ValueError):
            ConsumerTables(*values)
    assert ConsumerTables(*valid) == KERNEL_CONSUMER_TABLES


@pytest.mark.asyncio
async def test_consumer_applies_sequence_monotonically_and_persists_cursor(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=2)
    assert [event.aggregate_seq for event in events] == [1, 2]
    applied: list[int] = []
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    first = await consumer.deliver(SCOPE, events[0], _collect(applied))
    second = await consumer.deliver(SCOPE, events[1], _collect(applied))
    assert (first.status, first.last_applied_seq) == (DeliveryStatus.APPLIED, 1)
    assert (second.status, second.last_applied_seq) == (DeliveryStatus.APPLIED, SECOND_SEQ)
    assert applied == [1, 2]
    reopened = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    assert await reopened.cursor_seq(SCOPE) == SECOND_SEQ
    rows = await _rows(
        mcp_postgres,
        "SELECT count(*) AS total, count(applied_at) AS stamped "
        "FROM mcp.capability_view_event_inbox WHERE consumer_name = :name",
        name=CONSUMER,
    )
    assert dict(rows[0]) == {"total": SECOND_SEQ, "stamped": SECOND_SEQ}


@pytest.mark.asyncio
async def test_consumer_ignores_duplicate_and_late_without_reapplying(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=2)
    applied: list[int] = []
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    for event in events:
        await consumer.deliver(SCOPE, event, _collect(applied))
    applied.clear()
    first = await consumer.deliver(SCOPE, events[0], _collect(applied))
    second = await consumer.deliver(SCOPE, events[1], _collect(applied))
    assert (first.status, first.last_applied_seq) == (DeliveryStatus.DUPLICATE, SECOND_SEQ)
    assert (second.status, second.last_applied_seq) == (DeliveryStatus.DUPLICATE, SECOND_SEQ)
    assert applied == []
    assert await consumer.cursor_seq(SCOPE) == SECOND_SEQ


@pytest.mark.asyncio
async def test_consumer_records_gap_and_does_not_apply_until_filled(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=2)
    applied: list[int] = []
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    gap = await consumer.deliver(SCOPE, events[1], _collect(applied))
    assert (gap.status, gap.last_applied_seq) == (DeliveryStatus.GAP, 0)
    assert applied == []
    assert await consumer.cursor_seq(SCOPE) == 0
    assert await consumer.pending_gap(SCOPE) == SECOND_SEQ
    rows = await _rows(
        mcp_postgres,
        "SELECT expected_seq, observed_seq, event_id, payload_hash "
        "FROM mcp.capability_view_event_gaps WHERE consumer_name = :name",
        name=CONSUMER,
    )
    assert len(rows) == 1
    assert rows[0]["observed_seq"] == SECOND_SEQ
    assert rows[0]["event_id"] == events[1].event_id
    assert rows[0]["payload_hash"] == events[1].payload_hash
    results = await consumer.recover(SCOPE, events, _collect(applied))
    assert [result.status for result in results] == [DeliveryStatus.APPLIED, DeliveryStatus.APPLIED]
    assert [result.last_applied_seq for result in results] == [1, SECOND_SEQ]
    assert applied == [1, 2]
    assert await consumer.cursor_seq(SCOPE) == SECOND_SEQ
    assert await consumer.pending_gap(SCOPE) is None
    assert await _table_count(mcp_postgres, GAPS, consumer_name=CONSUMER) == 0


@pytest.mark.asyncio
async def test_consumer_detects_integrity_conflict_on_same_id_different_payload(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=2)
    applied: list[int] = []
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    original = events[0]
    accepted = await consumer.deliver(SCOPE, original, _collect(applied))
    assert accepted.status == DeliveryStatus.APPLIED
    forged_payload = {"workspace_id": "ws-1", "forged": True}
    forged = replace(original, payload=forged_payload, payload_hash=digest(forged_payload))
    conflict = await consumer.deliver(SCOPE, forged, _collect(applied))
    assert conflict.status == DeliveryStatus.INTEGRITY_CONFLICT
    assert conflict.last_applied_seq == 1
    assert applied == [1]
    rows = await _rows(
        mcp_postgres,
        "SELECT reason_code, event_id FROM mcp.capability_view_event_conflicts "
        "WHERE consumer_name = :name",
        name=CONSUMER,
    )
    assert len(rows) == 1
    assert rows[0]["reason_code"] == "event_identity_mismatch"
    assert rows[0]["event_id"] == forged.event_id
    sticky = await consumer.deliver(SCOPE, events[1], _collect(applied))
    assert sticky.status == DeliveryStatus.INTEGRITY_CONFLICT
    assert sticky.last_applied_seq == 1
    assert applied == [1]
    assert await consumer.cursor_seq(SCOPE) == 1


@pytest.mark.asyncio
async def test_consumer_apply_failure_rolls_back_cursor_and_inbox(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=1)
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)

    async def failing(_session: AsyncSession, _event: StoredEvent) -> None:
        raise RuntimeError("apply failed")

    with pytest.raises(RuntimeError, match="apply failed"):
        await consumer.deliver(SCOPE, events[0], failing)
    assert await consumer.cursor_seq(SCOPE) is None
    for table in (INBOX, CURSORS):
        assert await _table_count(mcp_postgres, table, consumer_name=CONSUMER) == 0
    applied: list[int] = []
    retried = await consumer.deliver(SCOPE, events[0], _collect(applied))
    assert (retried.status, retried.last_applied_seq) == (DeliveryStatus.APPLIED, 1)
    assert applied == [1]
    assert await consumer.cursor_seq(SCOPE) == 1


@pytest.mark.asyncio
async def test_consumer_rejects_event_for_another_scope(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=1)
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    with pytest.raises(ValueError, match="scope"):
        await consumer.deliver(OTHER_SCOPE, events[0], _collect([]))
    for table in _CONSUMER_TABLES:
        assert await _table_count(mcp_postgres, table) == 0


@pytest.mark.asyncio
async def test_consumer_tables_isolate_callers(clean_mcp: None, mcp_postgres: McpPostgres) -> None:
    events = await _consumer_events(mcp_postgres, times=1)
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    applied: list[int] = []
    await consumer.deliver(SCOPE, events[0], _collect(applied))
    other = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER)
    assert await other.cursor_seq(OTHER_SCOPE) is None
    assert await other.pending_gap(OTHER_SCOPE) is None
    other_filters = {"tenant_id": OTHER_SCOPE.tenant_id, "caller_id": OTHER_SCOPE.caller_id}
    for table in _CONSUMER_TABLES:
        assert await _table_count(mcp_postgres, table, **other_filters) == 0
    assert await _scoped_counts(mcp_postgres, OTHER_SCOPE) == dict.fromkeys(_CONSUMER_TABLES, 0)
    visible = await _scoped_counts(mcp_postgres, SCOPE)
    assert [visible[table] for table in _CONSUMER_TABLES] == [1, 1, 0, 0]


@pytest.mark.asyncio
async def test_inbox_trigger_rejects_event_that_does_not_exist_or_mismatches(
    clean_mcp: None, mcp_postgres: McpPostgres
) -> None:
    events = await _consumer_events(mcp_postgres, times=1)
    event = events[0]
    tampered = (
        {"event_id": "missing-event"},
        {"payload_hash": "sha256:" + "b" * 64},
        {"aggregate_seq": 2},
    )
    for change in tampered:
        with pytest.raises(DBAPIError) as error_info:
            async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
                await _insert_inbox_row(session, event, CONSUMER, **change)
        assert getattr(error_info.value.orig, "sqlstate", None) == "A0005"
    for table in (INBOX, CURSORS):
        assert await _table_count(mcp_postgres, table) == 0
    async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
        await _insert_inbox_row(session, event, CONSUMER)
    assert await _table_count(mcp_postgres, INBOX, consumer_name=CONSUMER) == 1
