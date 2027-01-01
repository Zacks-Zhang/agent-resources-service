"""能力视图发布事件中继与事件日志 replay（真实 PostgreSQL）。"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

import pytest
from bdd_support import FakeDiscovery, binding, discovered, make_stack
from mcp.capability.infrastructure_support import SCOPE
from mcp.capability.runtime import McpPostgres
from sqlalchemy import text

from ars.domains.mcp.infrastructure import CapabilityViewEventLog, CapabilityViewEventRelay
from ars.kernel.events import (
    Aggregate,
    Publication,
    ReplayIntegrityError,
    ResyncRequiredError,
    StalePublisherError,
    StoredEvent,
)

AGGREGATE = Aggregate("mcp", "tenant-1", "caller-a", "ws-1")
SECOND_SEQ = 2
SECOND_EPOCH = 2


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
