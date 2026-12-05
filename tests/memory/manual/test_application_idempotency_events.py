"""幂等记录与 outbox 事件：同事务提交、回滚无残留、连续序号与脱敏 payload。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import (
    CALLER_A,
    NOW,
    MemoryStack,
    caller_only_principal,
    db,
    make_event,
    make_space,
    read_events,
)

from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import ItemCreate, ItemPatch
from ars.domains.memory.application.unit_of_work import (
    CommandResult,
    IdempotentCommand,
    execute_idempotent,
)
from ars.domains.memory.domain import ActorKind, ItemKind, Sensitivity, SpaceStatus
from ars.domains.memory.domain.errors import IdempotencyConflict
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.kernel.events.models import digest

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
TRACE_ID_LENGTH = 32
PRINCIPAL_DIGEST = "sha256:" + "a" * 64
FORBIDDEN_PAYLOAD_KEYS = {"content", "content_digest", "token", "assertion", "secret"}
SPACE_EVENT_TYPES = ["memory.space.created", "memory.episode.appended"]
ITEM_EVENT_TYPES = ["memory.item.created", "memory.item.updated"]


async def _insert_space(tx: Any, space_id: str) -> CommandResult:
    await tx.spaces.insert(make_space(CALLER_A, space_id))
    await tx.events.append(make_event(CALLER_A, space_id))
    return CommandResult(
        status_code=HTTPStatus.CREATED, body={"space_id": space_id}, replayed=False
    )


def _command(request: dict[str, Any], key: str = "create-1") -> IdempotentCommand:
    return IdempotentCommand(
        operation="space.create",
        idempotency_key=key,
        request=request,
        principal_digest=PRINCIPAL_DIGEST,
        space_id=SPACE,
    )


async def _idempotent(tx: Any, request: dict[str, Any], key: str = "create-1") -> CommandResult:
    return await execute_idempotent(
        tx,
        CALLER_A,
        command=_command(request, key),
        action=lambda: _insert_space(tx, SPACE),
    )


async def test_idempotent_replay_and_conflict_share_the_transaction(stack: MemoryStack) -> None:
    unit_of_work = PostgresMemoryUnitOfWork(db(stack).app_factory)
    request: dict[str, Any] = {"space_id": SPACE, "retention_days": None}
    async with unit_of_work(CALLER_A) as tx:
        first = await _idempotent(tx, request)
    assert first.replayed is False
    async with unit_of_work(CALLER_A) as tx:
        replay = await _idempotent(tx, request)
    assert replay.replayed is True
    assert replay.body == first.body
    assert replay.status_code == HTTPStatus.CREATED
    async with unit_of_work(CALLER_A) as tx:
        with pytest.raises(IdempotencyConflict):
            await _idempotent(tx, {**request, "retention_days": 30})
    assert len(await read_events(db(stack))) == 1


async def test_rollback_leaves_no_idempotency_record_or_event(stack: MemoryStack) -> None:
    unit_of_work = PostgresMemoryUnitOfWork(db(stack).app_factory)
    with pytest.raises(RuntimeError, match="abort"):
        async with unit_of_work(CALLER_A) as tx:
            await _idempotent(tx, {"space_id": SPACE})
            raise RuntimeError("abort")
    async with unit_of_work(CALLER_A) as tx:
        again = await _idempotent(tx, {"space_id": SPACE})
    assert again.replayed is False
    assert len(await read_events(db(stack))) == 1


async def test_event_rollback_leaves_no_outbox_row(stack: MemoryStack) -> None:
    unit_of_work = PostgresMemoryUnitOfWork(db(stack).app_factory)
    with pytest.raises(RuntimeError, match="abort"):
        async with unit_of_work(CALLER_A) as tx:
            await tx.events.append(make_event(CALLER_A, SPACE))
            raise RuntimeError("abort")
    assert await read_events(db(stack)) == []


async def test_events_are_continuous_hashed_and_free_of_content(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    services = stack.services
    await services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    episode = await services.episodes.append(
        principal,
        EpisodeAppend(
            space_id=SPACE,
            actor_kind=ActorKind.USER,
            actor_ref="user-1",
            occurred_at=NOW,
            source_ref="chat://room/1#m1",
            sensitivity=Sensitivity.SENSITIVE,
            content="正文不得进入事件 secret-sentinel",
        ),
        idempotency_key="episode-1",
    )
    created = await services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="条目正文也不得进入事件",
            valid_from=NOW,
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    item_id = UUID(str(created.body["item_id"]))
    await services.items.patch(
        principal,
        item_id,
        ItemPatch(expected_revision=1, reason="manual", content="修订正文"),
        idempotency_key="patch-1",
    )
    events = await read_events(db(stack))
    by_aggregate: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        by_aggregate.setdefault(event["aggregate_id"], []).append(event)
    assert set(by_aggregate) == {SPACE, str(item_id)}
    for aggregate_events in by_aggregate.values():
        assert [event["aggregate_seq"] for event in aggregate_events] == list(
            range(1, len(aggregate_events) + 1)
        )
    assert [event["event_type"] for event in by_aggregate[SPACE]] == SPACE_EVENT_TYPES
    assert [event["event_type"] for event in by_aggregate[str(item_id)]] == ITEM_EVENT_TYPES
    for event in events:
        assert event["payload_hash"] == digest(event["payload"])
        assert event["occurred_at"] == NOW
        assert len(event["trace_id"]) == TRACE_ID_LENGTH
        assert not FORBIDDEN_PAYLOAD_KEYS & set(event["payload"])
        serialized = str(event["payload"]).lower()
        assert "正文" not in serialized
        assert "secret-sentinel" not in serialized
    appended = by_aggregate[SPACE][1]["payload"]
    assert appended["episode_id"] == episode.body["episode_id"]
    assert appended["sensitivity"] == "sensitive"


async def test_forgotten_space_remains_readable_as_forgotten(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    await stack.services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="needle",
            valid_from=NOW,
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    view = await stack.services.spaces.get(principal, SPACE)
    assert view["status"] == SpaceStatus.FORGOTTEN.value
    assert cast(int, view["revision"]) > 1
