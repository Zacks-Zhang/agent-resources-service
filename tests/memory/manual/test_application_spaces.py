"""MemorySpace 应用服务：创建、读取、幂等重放与跨 caller 隔离。"""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus

import pytest
from memory.manual.support import CALLER_B, NOW, MemoryStack, caller_only_principal, db, read_events

from ars.domains.memory.domain.errors import (
    IdempotencyConflict,
    SpaceAlreadyExists,
    SpaceNotFound,
)

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

RETENTION_DAYS = 30
SPACE_KEYS = {"space_id", "status", "retention_days", "revision", "created_at", "updated_at"}


async def test_create_space_returns_view_and_event(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    result = await stack.services.spaces.create(
        admin, space_id="space-1", retention_days=RETENTION_DAYS, idempotency_key="create-1"
    )
    assert result.status_code == HTTPStatus.CREATED
    assert result.replayed is False
    view = result.body
    assert set(view) == SPACE_KEYS
    assert view["space_id"] == "space-1"
    assert view["status"] == "active"
    assert view["retention_days"] == RETENTION_DAYS
    assert view["revision"] == 1
    assert view["created_at"] == "2026-12-05T12:00:00Z"
    assert view["updated_at"] == view["created_at"]
    events = await read_events(db(stack))
    assert [
        (event["event_type"], event["aggregate_id"], event["aggregate_seq"]) for event in events
    ] == [("memory.space.created", "space-1", 1)]
    assert events[0]["payload"]["space_id"] == "space-1"
    assert events[0]["payload"]["revision"] == 1


async def test_get_space_reads_back_and_hides_other_callers(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    created = await stack.services.spaces.create(
        admin, space_id="space-1", retention_days=None, idempotency_key="create-1"
    )
    fetched = await stack.services.spaces.get(admin, "space-1")
    assert fetched == created.body
    assert fetched["retention_days"] is None
    with pytest.raises(SpaceNotFound):
        await stack.services.spaces.get(admin, "missing")
    other = await caller_only_principal(caller=CALLER_B)
    with pytest.raises(SpaceNotFound):
        await stack.services.spaces.get(other, "space-1")


async def test_duplicate_space_id_is_rejected_unless_replayed(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    first = await stack.services.spaces.create(
        admin, space_id="space-1", retention_days=None, idempotency_key="create-1"
    )
    replay = await stack.services.spaces.create(
        admin, space_id="space-1", retention_days=None, idempotency_key="create-1"
    )
    assert replay.replayed is True
    assert replay.status_code == HTTPStatus.CREATED
    assert replay.body == first.body
    with pytest.raises(SpaceAlreadyExists):
        await stack.services.spaces.create(
            admin, space_id="space-1", retention_days=7, idempotency_key="create-2"
        )
    with pytest.raises(IdempotencyConflict):
        await stack.services.spaces.create(
            admin, space_id="space-1", retention_days=7, idempotency_key="create-1"
        )
    events = await read_events(db(stack))
    assert [event["event_type"] for event in events] == ["memory.space.created"]


async def test_space_view_timestamps_follow_the_clock(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    stack.clock.advance(timedelta(minutes=5))
    result = await stack.services.spaces.create(
        admin, space_id="space-1", retention_days=None, idempotency_key="create-1"
    )
    assert result.body["created_at"] == "2026-12-05T12:05:00Z"
    assert str(result.body["created_at"]) > NOW.isoformat()
