"""独立审查回归：actor 可见性、并发写入/遗忘/任务事件、幂等键作用域与重放边界。"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.runtime import MemoryPostgres, caller_transaction
from memory.manual.support import (
    CALLER_A,
    NOW,
    ActorSpec,
    LoopRunner,
    MemoryStack,
    StaticClock,
    actor_principal,
    api_headers,
    build_api_harness,
    caller_only_principal,
    db,
    make_identity,
    read_events,
)
from sqlalchemy import text

from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import (
    ItemCreate,
    ItemPatch,
    ProvenanceSpec,
    RevisionResolve,
)
from ars.domains.memory.application.task_execution import TaskRunner
from ars.domains.memory.application.unit_of_work import AcceptedTask, CommandResult
from ars.domains.memory.domain import (
    ActorKind,
    ItemKind,
    ProvenanceKind,
    Resolution,
    Sensitivity,
    TaskStatus,
)
from ars.domains.memory.domain.errors import (
    ExportNotReady,
    IdempotencyConflict,
    ItemNotFound,
    MemoryError,
    RevisionConflict,
    SpaceAlreadyExists,
    SpaceNotActive,
    TaskNotFound,
)
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
ITEMS = 3
CONTENT = "actor 绑定记忆"


def _episode(space_id: str = SPACE, key: str = "chat://1") -> EpisodeAppend:
    return EpisodeAppend(
        space_id=space_id,
        actor_kind=ActorKind.USER,
        actor_ref="user-1",
        occurred_at=NOW,
        source_ref=key,
        sensitivity=Sensitivity.NORMAL,
        content="原始记录",
    )


def _item(space_id: str = SPACE, content: str = CONTENT) -> ItemCreate:
    return ItemCreate(
        space_id=space_id,
        kind=ItemKind.SEMANTIC,
        content=content,
        valid_from=NOW,
        valid_until=None,
        importance=10,
    )


async def _space(principal: MemoryPrincipal, stack: MemoryStack) -> None:
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )


async def _actor_space(stack: MemoryStack) -> MemoryPrincipal:
    principal = await actor_principal(make_identity())
    await _space(principal, stack)
    return principal


async def test_f1_other_actors_cannot_read_patch_or_delete_actor_bound_items(
    stack: MemoryStack,
) -> None:
    owner = await _actor_space(stack)
    created = await stack.services.items.create(owner, _item(), idempotency_key="item-1")
    item_id = UUID(str(created.body["item_id"]))
    caller_only = await caller_only_principal()
    other_actor = await actor_principal(make_identity(ActorSpec(session_epoch="9")))
    for principal in (caller_only, other_actor):
        with pytest.raises(ItemNotFound):
            await stack.services.items.get(principal, item_id)
        with pytest.raises(ItemNotFound):
            await stack.services.items.patch(
                principal,
                item_id,
                ItemPatch(expected_revision=1, reason="takeover", content="劫持"),
                idempotency_key="patch-other",
            )
        with pytest.raises(ItemNotFound):
            await stack.services.items.delete(
                principal, item_id, reason="takeover", idempotency_key="delete-other"
            )
    assert (await stack.services.items.get(owner, item_id))["content"] == CONTENT


async def test_f1_api_returns_problem_json_for_actor_bound_item(
    memory_postgres: MemoryPostgres,
) -> None:
    identity = make_identity()
    harness = build_api_harness(memory_postgres, identity=identity)
    actor = api_headers(assertion=identity.assertion)
    with harness.client:
        space = harness.client.post(
            "/api/v1/callers/caller-a/memory-spaces",
            headers={**actor, "Idempotency-Key": "space-1"},
            json={"space_id": SPACE, "retention_days": None},
        )
        assert space.status_code == HTTPStatus.CREATED, space.text
        created = harness.client.post(
            "/api/v1/callers/caller-a/memory-items",
            headers={**actor, "Idempotency-Key": "item-1"},
            json={
                "space_id": SPACE,
                "kind": "semantic",
                "content": CONTENT,
                "valid_from": "2026-12-05T12:00:00Z",
                "valid_until": None,
                "importance": 10,
                "provenance": [],
            },
        )
        assert created.status_code == HTTPStatus.CREATED, created.text
        path = f"/api/v1/callers/caller-a/memory-items/{created.json()['item_id']}"
        caller_only = api_headers()
        read = harness.client.get(path, headers=caller_only)
        assert read.status_code == HTTPStatus.NOT_FOUND
        assert read.headers["content-type"].startswith("application/problem+json")
        assert read.json()["code"] == "item_not_found"
        patched = harness.client.patch(
            path,
            headers={**caller_only, "Idempotency-Key": "p"},
            json={"expected_revision": 1, "reason": "takeover", "content": "劫持"},
        )
        assert patched.status_code == HTTPStatus.NOT_FOUND
        assert patched.json()["code"] == "item_not_found"
        deleted = harness.client.request(
            "DELETE", path, headers={**caller_only, "Idempotency-Key": "d"}, json={"reason": "x"}
        )
        assert deleted.status_code == HTTPStatus.NOT_FOUND
        assert deleted.json()["code"] == "item_not_found"
        owner_view = harness.client.get(path, headers=actor)
        assert owner_view.status_code == HTTPStatus.OK
        assert owner_view.json()["content"] == CONTENT


async def test_f2_concurrent_patch_and_forget_complete_without_deadlock(stack: MemoryStack) -> None:
    owner = await _actor_space(stack)
    created = await stack.services.items.create(owner, _item(), idempotency_key="item-1")
    item_id = UUID(str(created.body["item_id"]))

    async def patch() -> Any:
        return await stack.services.items.patch(
            owner,
            item_id,
            ItemPatch(expected_revision=1, reason="race", content="并发修订"),
            idempotency_key="patch-race",
        )

    async def forget() -> Any:
        return await stack.services.consolidation.forget(
            owner, space_id=SPACE, reason="race", idempotency_key="forget-race"
        )

    patch_result, forget_result = await asyncio.gather(patch(), forget(), return_exceptions=True)
    for outcome in (patch_result, forget_result):
        assert not isinstance(outcome, BaseException) or isinstance(outcome, MemoryError), outcome
    assert isinstance(forget_result, AcceptedTask)
    if isinstance(patch_result, CommandResult):
        assert patch_result.status_code == HTTPStatus.OK
    else:
        assert isinstance(patch_result, (ItemNotFound, RevisionConflict))
    space = await stack.services.spaces.get(owner, SPACE)
    assert space["status"] == "forgotten"
    task = forget_result.task
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker")
    assert done is not None and done.status is TaskStatus.SUCCEEDED


async def test_f3_task_finish_serializes_with_concurrent_episode_append(stack: MemoryStack) -> None:
    owner = await _actor_space(stack)
    await stack.services.items.create(owner, _item(), idempotency_key="item-1")
    accepted = await stack.services.consolidation.export(
        owner, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    task_id = accepted.task.task_id
    lock_held = asyncio.Event()
    release_lock = asyncio.Event()

    async def hold_space_lock() -> None:
        async with caller_transaction(db(stack).app_factory, CALLER_A) as session:
            await session.execute(
                text("SELECT 1 FROM memory.memory_spaces WHERE space_id = :space_id FOR UPDATE"),
                {"space_id": SPACE},
            )
            lock_held.set()
            await release_lock.wait()

    holder = asyncio.create_task(hold_space_lock())
    await lock_held.wait()
    runner = asyncio.create_task(
        stack.services.consolidation.run_once(CALLER_A, task_id, owner="worker")
    )
    await asyncio.sleep(0.05)
    assert not runner.done()
    appender = asyncio.create_task(
        stack.services.episodes.append(owner, _episode(key="chat://2"), idempotency_key="ep-2")
    )
    await asyncio.sleep(0.05)
    assert not appender.done()
    release_lock.set()
    done, appended = await asyncio.gather(runner, appender, return_exceptions=True)
    await holder
    assert not isinstance(done, BaseException), done
    assert not isinstance(appended, BaseException), appended
    assert done is not None and done.status is TaskStatus.SUCCEEDED
    events = [event for event in await read_events(db(stack)) if event["aggregate_id"] == SPACE]
    assert [event["aggregate_seq"] for event in events] == list(range(1, len(events) + 1))
    assert sorted(event["event_type"] for event in events) == [
        "memory.episode.appended",
        "memory.space.created",
        "memory.task.updated",
        "memory.task.updated",
    ]


async def test_f4_same_caller_different_actors_do_not_share_idempotency_keys(
    stack: MemoryStack,
) -> None:
    first_actor = await _actor_space(stack)
    second_actor = await actor_principal(make_identity(ActorSpec(session_epoch="8")))
    third_actor = await actor_principal(make_identity(ActorSpec(session_epoch="9")))
    first = await stack.services.items.create(first_actor, _item(), idempotency_key="same-key")
    second = await stack.services.items.create(second_actor, _item(), idempotency_key="same-key")
    third = await stack.services.items.create(
        third_actor, _item(content="不同正文"), idempotency_key="same-key"
    )
    assert first.replayed is False and second.replayed is False and third.replayed is False
    assert len({first.body["item_id"], second.body["item_id"], third.body["item_id"]}) == ITEMS
    replay = await stack.services.items.create(first_actor, _item(), idempotency_key="same-key")
    assert replay.replayed is True
    assert replay.body == first.body
    with pytest.raises(IdempotencyConflict):
        await stack.services.items.create(
            second_actor, _item(content="不同正文"), idempotency_key="same-key"
        )


async def test_f5_forgotten_space_replays_neither_episodes_nor_items(stack: MemoryStack) -> None:
    owner = await _actor_space(stack)
    await stack.services.episodes.append(owner, _episode(), idempotency_key="ep-1")
    await stack.services.items.create(owner, _item(), idempotency_key="item-1")
    await stack.services.consolidation.forget(
        owner, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(SpaceNotActive):
        await stack.services.episodes.append(owner, _episode(), idempotency_key="ep-1")
    with pytest.raises(SpaceNotActive):
        await stack.services.items.create(owner, _item(), idempotency_key="item-1")


async def test_f6_concurrent_same_key_creates_single_item(stack: MemoryStack) -> None:
    owner = await _actor_space(stack)

    async def create(key: str) -> CommandResult:
        return await stack.services.items.create(owner, _item(), idempotency_key=key)

    left, right = await asyncio.gather(create("race-key"), create("race-key"))
    assert sorted([left.replayed, right.replayed]) == [False, True]
    assert left.body == right.body
    async with db(stack).admin_engine.connect() as connection:
        count = await connection.scalar(text("SELECT count(*) FROM memory.memory_items"))
    assert count == 1


async def test_f6_concurrent_same_space_name_yields_one_create_one_conflict(
    stack: MemoryStack,
) -> None:
    owner = await caller_only_principal()

    async def create(key: str) -> Any:
        return await stack.services.spaces.create(
            owner, space_id=SPACE, retention_days=None, idempotency_key=key
        )

    left, right = await asyncio.gather(create("space-a"), create("space-b"), return_exceptions=True)
    assert not isinstance(left, BaseException) or isinstance(left, MemoryError)
    assert not isinstance(right, BaseException) or isinstance(right, MemoryError)
    outcomes = [left, right]
    assert sum(isinstance(outcome, CommandResult) for outcome in outcomes) == 1
    assert sum(isinstance(outcome, SpaceAlreadyExists) for outcome in outcomes) == 1


async def test_f7_episode_read_through_wrong_space_path_is_not_found(
    memory_postgres: MemoryPostgres,
) -> None:
    harness = build_api_harness(memory_postgres)
    with harness.client:
        assert (
            harness.client.post(
                "/api/v1/callers/caller-a/memory-spaces",
                headers=api_headers(idempotency_key="space-1"),
                json={"space_id": SPACE, "retention_days": None},
            ).status_code
            == HTTPStatus.CREATED
        )
        assert (
            harness.client.post(
                "/api/v1/callers/caller-a/memory-spaces",
                headers=api_headers(idempotency_key="space-2"),
                json={"space_id": "space-2", "retention_days": None},
            ).status_code
            == HTTPStatus.CREATED
        )
        episode = harness.client.post(
            f"/api/v1/callers/caller-a/memory-spaces/{SPACE}/episodes",
            headers=api_headers(idempotency_key="ep-1"),
            json={
                "actor": {"kind": "user", "ref": "user-1"},
                "occurred_at": "2026-11-25T12:00:00Z",
                "source_ref": "chat://1",
                "sensitivity": "normal",
                "content": "原始记录",
            },
        )
        assert episode.status_code == HTTPStatus.CREATED
        wrong_space = harness.client.get(
            f"/api/v1/callers/caller-a/memory-spaces/space-2/episodes/"
            f"{episode.json()['episode_id']}",
            headers=api_headers(),
        )
        assert wrong_space.status_code == HTTPStatus.NOT_FOUND
        assert wrong_space.json()["code"] == "episode_not_found"
        right_space = harness.client.get(
            f"/api/v1/callers/caller-a/memory-spaces/{SPACE}/episodes/"
            f"{episode.json()['episode_id']}",
            headers=api_headers(),
        )
        assert right_space.status_code == HTTPStatus.OK


async def test_f9_resolve_rejected_on_forgotten_item_is_not_found(stack: MemoryStack) -> None:
    owner = await caller_only_principal()
    await _space(owner, stack)
    created = await stack.services.items.create(owner, _item(), idempotency_key="item-1")
    item_id = UUID(str(created.body["item_id"]))
    await stack.services.items.delete(owner, item_id, reason="gone", idempotency_key="delete-1")
    with pytest.raises(ItemNotFound):
        await stack.services.items.resolve(
            owner,
            item_id,
            RevisionResolve(
                revision=1,
                resolution=Resolution.REJECTED,
                expected_current_revision=2,
                reason="late",
            ),
            idempotency_key="resolve-1",
        )
    with pytest.raises(TaskNotFound):
        await stack.services.consolidation.export_artifact(owner, UUID(int=0))
    with pytest.raises(IdempotencyConflict):
        await stack.services.items.create(
            owner, _item(content="不同正文"), idempotency_key="item-1"
        )
    history = cast(
        list[dict[str, Any]], (await stack.services.items.revisions(owner, item_id))["revisions"]
    )
    assert history[-1]["change_type"] == "forget"


async def _space_item_count(stack: MemoryStack, space_id: str) -> int:
    async with db(stack).admin_engine.connect() as connection:
        value = await connection.scalar(
            text("SELECT count(*) FROM memory.memory_items WHERE space_id = :space_id"),
            {"space_id": space_id},
        )
    return int(value or 0)


async def test_provenance_episode_in_other_space_is_rejected_for_actor(
    stack: MemoryStack,
) -> None:
    owner = await _actor_space(stack)
    episode = await stack.services.episodes.append(owner, _episode(), idempotency_key="ep-1")
    await stack.services.spaces.create(
        owner, space_id="space-2", retention_days=None, idempotency_key="space-2"
    )
    items_before = await _space_item_count(stack, "space-2")
    with pytest.raises(MemoryError):
        await stack.services.items.create(
            owner,
            ItemCreate(
                space_id="space-2",
                kind=ItemKind.SEMANTIC,
                content="引用别的空间的 episode",
                valid_from=NOW,
                valid_until=None,
                importance=1,
                provenance=(
                    ProvenanceSpec(
                        source_kind=ProvenanceKind.EPISODE,
                        source_ref="chat://1",
                        episode_id=UUID(str(episode.body["episode_id"])),
                    ),
                ),
            ),
            idempotency_key="item-2",
        )
    assert await _space_item_count(stack, "space-2") == items_before


async def test_f9_actor_cannot_resolve_own_forgotten_item(stack: MemoryStack) -> None:
    owner = await _actor_space(stack)
    created = await stack.services.items.create(owner, _item(), idempotency_key="item-1")
    item_id = UUID(str(created.body["item_id"]))
    await stack.services.items.delete(owner, item_id, reason="gone", idempotency_key="delete-1")
    with pytest.raises(ItemNotFound):
        await stack.services.items.resolve(
            owner,
            item_id,
            RevisionResolve(
                revision=1,
                resolution=Resolution.REJECTED,
                expected_current_revision=2,
                reason="late",
            ),
            idempotency_key="resolve-1",
        )
    with pytest.raises(ItemNotFound):
        await stack.services.items.resolve(
            owner,
            item_id,
            RevisionResolve(
                revision=1,
                resolution=Resolution.ACCEPTED,
                expected_current_revision=2,
                reason="late",
            ),
            idempotency_key="resolve-2",
        )


async def test_f9_admin_resolve_in_forgotten_space_is_not_found(stack: MemoryStack) -> None:
    """整空间遗忘后，管理员通过 revision 日志仍能定位 item，但锁定阶段因空间非活跃而 404。"""

    principal = await caller_only_principal()
    await _space(principal, stack)
    created = await stack.services.items.create(principal, _item(), idempotency_key="item-1")
    item_id = UUID(str(created.body["item_id"]))
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    revisions_before = await stack.services.items.revisions(principal, item_id)
    events_before = len(await read_events(db(stack)))
    for index, resolution in enumerate((Resolution.ACCEPTED, Resolution.REJECTED)):
        with pytest.raises(ItemNotFound):
            await stack.services.items.resolve(
                principal,
                item_id,
                RevisionResolve(
                    revision=1,
                    resolution=resolution,
                    expected_current_revision=2,
                    reason="late",
                ),
                idempotency_key=f"resolve-{index}",
            )
    assert await stack.services.items.revisions(principal, item_id) == revisions_before
    assert len(await read_events(db(stack))) == events_before


async def test_forgotten_space_removes_export_artifacts_and_hides_download(
    stack: MemoryStack,
) -> None:
    principal = await caller_only_principal()
    await _space(principal, stack)
    await stack.services.items.create(principal, _item(), idempotency_key="item-1")
    accepted = await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    done = await stack.services.consolidation.run_once(
        CALLER_A, accepted.task.task_id, owner="worker"
    )
    assert done is not None and done.status is TaskStatus.SUCCEEDED
    artifact = await stack.services.consolidation.export_artifact(principal, accepted.task.task_id)
    assert artifact["item_count"] == 1
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(ExportNotReady):
        await stack.services.consolidation.export_artifact(principal, accepted.task.task_id)
    async with db(stack).admin_engine.connect() as connection:
        remaining = await connection.scalar(
            text("SELECT count(*) FROM memory.memory_export_artifacts WHERE space_id = :space_id"),
            {"space_id": SPACE},
        )
    assert remaining == 0


def test_forgotten_space_export_download_is_409_over_http(
    memory_postgres: MemoryPostgres,
) -> None:
    harness = build_api_harness(memory_postgres)
    admin = api_headers()
    with harness.client:
        assert (
            harness.client.post(
                "/api/v1/callers/caller-a/memory-spaces",
                headers={**admin, "Idempotency-Key": "space-1"},
                json={"space_id": SPACE, "retention_days": None},
            ).status_code
            == HTTPStatus.CREATED
        )
        assert (
            harness.client.post(
                "/api/v1/callers/caller-a/memory-items",
                headers={**admin, "Idempotency-Key": "item-1"},
                json={
                    "space_id": SPACE,
                    "kind": "semantic",
                    "content": "可导出",
                    "valid_from": "2026-12-05T12:00:00Z",
                    "valid_until": None,
                    "importance": 1,
                    "provenance": [],
                },
            ).status_code
            == HTTPStatus.CREATED
        )
        accepted = harness.client.post(
            f"/api/v1/callers/caller-a/memory-spaces/{SPACE}:export",
            headers={**admin, "Idempotency-Key": "export-1"},
            json={"max_items": 10},
        )
        assert accepted.status_code == HTTPStatus.ACCEPTED
        task_id = accepted.json()["task_id"]
        runner = LoopRunner()
        try:
            runner.run(harness.services.consolidation.run_once(CALLER_A, UUID(task_id), owner="w"))
        finally:
            runner.close()
        download = f"/api/v1/callers/caller-a/memory/tasks/{task_id}/export"
        assert harness.client.get(download, headers=admin).status_code == HTTPStatus.OK
        assert (
            harness.client.post(
                f"/api/v1/callers/caller-a/memory-spaces/{SPACE}:forget",
                headers={**admin, "Idempotency-Key": "forget-1"},
                json={"reason": "cleanup"},
            ).status_code
            == HTTPStatus.ACCEPTED
        )
        hidden = harness.client.get(download, headers=admin)
        assert hidden.status_code == HTTPStatus.CONFLICT
        assert hidden.headers["content-type"].startswith("application/problem+json")
        assert hidden.json()["code"] == "export_not_ready"


class _ForgettingExportRunner(TaskRunner):
    """在产物已生成、写回之前的窗口遗忘空间，确定性复现 claim 与 forget 的交错。"""

    def __init__(
        self,
        *,
        forget: Callable[[], Awaitable[Any]],
        clock: Any,
        external: Any,
        factory: Any,
    ) -> None:
        super().__init__(uow=PostgresMemoryUnitOfWork(factory), clock=clock, external=external)
        self._forget = forget

    async def _export_outcome(self, scope: Any, task: Any) -> Any:
        await self._forget()
        return await super()._export_outcome(scope, task)


async def _space_artifact_count(stack: MemoryStack) -> int:
    async with db(stack).admin_engine.connect() as connection:
        value = await connection.scalar(
            text("SELECT count(*) FROM memory.memory_export_artifacts WHERE space_id = :s"),
            {"s": SPACE},
        )
    return int(value or 0)


async def test_forget_between_export_claim_and_finish_fails_without_artifact(
    stack: MemoryStack,
) -> None:
    principal = await caller_only_principal()
    await _space(principal, stack)
    await stack.services.items.create(principal, _item(), idempotency_key="item-1")
    accepted = await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )

    async def forget() -> Any:
        return await stack.services.consolidation.forget(
            principal, space_id=SPACE, reason="interleaved", idempotency_key="forget-x"
        )

    runner = _ForgettingExportRunner(
        forget=forget, clock=stack.clock, external=stack.external, factory=db(stack).app_factory
    )
    done = await runner.run_once(CALLER_A, accepted.task.task_id, owner="worker")
    assert done is not None
    assert done.status is TaskStatus.FAILED
    assert done.error_code == "space_not_active"
    assert await _space_artifact_count(stack) == 0
    with pytest.raises(ExportNotReady):
        await stack.services.consolidation.export_artifact(principal, accepted.task.task_id)
    task = await stack.services.consolidation.task(principal, accepted.task.task_id)
    assert task is not None
    assert task["status"] == "failed"
    error = cast(dict[str, Any], task["error"])
    assert error["code"] == "space_not_active"


def test_forget_between_export_claim_and_finish_is_409_over_http(
    memory_postgres: MemoryPostgres,
) -> None:
    harness = build_api_harness(memory_postgres)
    admin = api_headers()
    runner = LoopRunner()
    try:
        with harness.client:
            assert (
                harness.client.post(
                    "/api/v1/callers/caller-a/memory-spaces",
                    headers={**admin, "Idempotency-Key": "space-1"},
                    json={"space_id": SPACE, "retention_days": None},
                ).status_code
                == HTTPStatus.CREATED
            )
            assert (
                harness.client.post(
                    "/api/v1/callers/caller-a/memory-items",
                    headers={**admin, "Idempotency-Key": "item-1"},
                    json={
                        "space_id": SPACE,
                        "kind": "semantic",
                        "content": "交错导出",
                        "valid_from": "2026-12-05T12:00:00Z",
                        "valid_until": None,
                        "importance": 1,
                        "provenance": [],
                    },
                ).status_code
                == HTTPStatus.CREATED
            )
            accepted = harness.client.post(
                f"/api/v1/callers/caller-a/memory-spaces/{SPACE}:export",
                headers={**admin, "Idempotency-Key": "export-1"},
                json={"max_items": 10},
            )
            assert accepted.status_code == HTTPStatus.ACCEPTED
            task_id = UUID(accepted.json()["task_id"])

            async def interleave() -> Any:
                principal = await caller_only_principal()

                async def forget() -> Any:
                    return await harness.services.consolidation.forget(
                        principal, space_id=SPACE, reason="interleaved", idempotency_key="forget-x"
                    )

                forgetting = _ForgettingExportRunner(
                    forget=forget,
                    clock=StaticClock(),
                    external=harness.external,
                    factory=memory_postgres.app_factory,
                )
                return await forgetting.run_once(CALLER_A, task_id, owner="worker")

            done = runner.run(interleave())
            assert done is not None and done.error_code == "space_not_active"
            download = f"/api/v1/callers/caller-a/memory/tasks/{task_id}/export"
            response = harness.client.get(download, headers=admin)
            assert response.status_code == HTTPStatus.CONFLICT
            assert response.headers["content-type"].startswith("application/problem+json")
            assert response.json()["code"] == "export_not_ready"
    finally:
        runner.close()
