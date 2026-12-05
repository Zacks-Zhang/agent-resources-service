"""forget/export 任务：同步 tombstone、缓存失效、外部清理对账、有界导出与租约。"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import (
    CALLER_A,
    CALLER_B,
    NOW,
    ItemSeed,
    MemoryStack,
    caller_only_principal,
    count_rows,
    db,
    read_events,
    seed_items,
)

from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import ItemCreate, ItemPatch, ProvenanceSpec
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.domain import (
    ActorKind,
    ExternalCleanup,
    ItemKind,
    ProvenanceKind,
    Sensitivity,
    TaskKind,
    TaskStatus,
)
from ars.domains.memory.domain.errors import (
    ExportNotReady,
    ItemNotFound,
    SpaceNotActive,
    SpaceNotFound,
    StaleLease,
    TaskNotFound,
)
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.kernel.events.models import digest

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
REASON = "cleanup"
ITEM_COUNT = 2
SPACE_FORGET_EVENT_SEQ = 3
EXPORT_LIMIT = 1
BYTE_LIMIT_ITEMS = 70
BYTE_LIMIT_CONTENT = "x" * 16384
LEASE_SECONDS = 60
MAX_ITEMS = 10
SECOND = 2
SPACE_EVENT_TYPES = [
    "memory.space.created",
    "memory.episode.appended",
    "memory.space.forgotten",
    "memory.task.updated",
]


async def _space_with_items(
    stack: MemoryStack, *, count: int = ITEM_COUNT, patch: bool = False
) -> tuple[MemoryPrincipal, list[UUID]]:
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
            sensitivity=Sensitivity.NORMAL,
            content="原始记录",
        ),
        idempotency_key="episode-1",
    )
    ids: list[UUID] = []
    for index in range(count):
        created = await services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content=f"记忆条目 {index}",
                valid_from=NOW,
                valid_until=None,
                importance=10,
                provenance=(
                    ProvenanceSpec(
                        source_kind=ProvenanceKind.EPISODE,
                        source_ref="chat://room/1#m1",
                        episode_id=UUID(str(episode.body["episode_id"])),
                    ),
                ),
            ),
            idempotency_key=f"item-{index}",
        )
        ids.append(UUID(str(created.body["item_id"])))
    if patch:
        await services.items.patch(
            principal,
            ids[0],
            ItemPatch(
                expected_revision=1,
                reason="manual correction",
                content="记忆条目 0（已修订）",
            ),
            idempotency_key="patch-0",
        )
    return principal, ids


def _finished(task: Any, owner: str) -> Any:
    """模拟 TaskRunner 的终态写回：清理租约并带上 result_ref，满足表级 CHECK。"""

    return replace(
        task,
        status=TaskStatus.SUCCEEDED,
        result_ref=f"ars://memory/forget/{task.task_id}",
        finished_at=NOW,
        updated_at=NOW,
        lease_owner=None,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
    )


async def _forget(stack: MemoryStack, principal: MemoryPrincipal, *, key: str = "forget-1") -> Any:
    return await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason=REASON, idempotency_key=key
    )


async def test_forget_tombstones_synchronously_and_invalidates_cache(
    stack: MemoryStack,
) -> None:
    principal, ids = await _space_with_items(stack)
    query = SearchRequest(
        space_id=SPACE,
        as_of=None,
        valid_only=False,
        top_k=10,
        query=None,
        kind=None,
        user=None,
        agent=None,
        session=None,
    )
    found = await stack.services.search.search(principal, query)
    assert len(cast(list[Any], found["items"])) == ITEM_COUNT
    puts_before = stack.cache.puts
    revision_before = cast(int, (await stack.services.spaces.get(principal, SPACE))["revision"])
    accepted = await _forget(stack, principal)
    task = accepted.task
    assert accepted.result.status_code == HTTPStatus.ACCEPTED
    assert task.kind == TaskKind.FORGET
    assert task.status == TaskStatus.QUEUED
    assert task.external_cleanup == ExternalCleanup.PENDING_RECONCILIATION
    assert task.request_hash == digest({"space_id": SPACE, "reason": REASON})
    assert task.owner_digest == principal.owner_digest
    assert task.authz_context_hash == principal.authz_context_hash
    assert task.attempt == 0
    assert task.deadline_at == NOW + timedelta(hours=1)
    assert task.lease_owner is None
    space = await stack.services.spaces.get(principal, SPACE)
    assert space["status"] == "forgotten"
    assert space["revision"] == revision_before + 1
    for item_id in ids:
        with pytest.raises(ItemNotFound):
            await stack.services.items.get(principal, item_id)
        revisions = cast(
            list[dict[str, Any]],
            (await stack.services.items.revisions(principal, item_id))["revisions"],
        )
        assert revisions[-1]["change_type"] == "forget"
        assert revisions[-1]["reason"] == REASON
    assert (await stack.services.search.search(principal, query))["items"] == []
    assert stack.cache.invalidations[-1] == (CALLER_A, SPACE)
    assert stack.cache.puts == puts_before
    events = await read_events(db(stack))
    space_events = [event for event in events if event["aggregate_id"] == SPACE]
    assert [event["event_type"] for event in space_events] == SPACE_EVENT_TYPES
    assert [event["aggregate_seq"] for event in space_events] == [1, 2, 3, 4]
    forgotten = [event for event in events if event["event_type"] == "memory.item.forgotten"]
    assert len(forgotten) == ITEM_COUNT
    assert all(event["payload"]["reason_code"] == "space_forget" for event in forgotten)
    assert all(event["payload"]["task_id"] == str(task.task_id) for event in forgotten)
    space_event = next(event for event in events if event["event_type"] == "memory.space.forgotten")
    assert space_event["payload"]["tombstoned_items"] == ITEM_COUNT
    assert space_event["aggregate_seq"] == SPACE_FORGET_EVENT_SEQ


async def test_run_once_completes_with_no_external_cleanup(stack: MemoryStack) -> None:
    principal, _ = await _space_with_items(stack)
    task = (await _forget(stack, principal)).task
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.SUCCEEDED
    assert done.external_cleanup == ExternalCleanup.NOT_REQUIRED
    assert done.result_ref == f"ars://memory/forget/{task.task_id}"
    assert done.error_code is None
    assert done.finished_at == NOW
    assert done.lease_owner is None
    assert stack.external.calls == [(SPACE, ())]
    assert (
        await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-2")
        is None
    )
    events = await read_events(db(stack))
    assert events[-1]["event_type"] == "memory.task.updated"


async def test_repeated_forget_returns_original_task_without_new_events(
    stack: MemoryStack,
) -> None:
    principal, _ = await _space_with_items(stack)
    first = await _forget(stack, principal)
    events_before = await read_events(db(stack))
    second = await _forget(stack, principal, key="forget-2")
    assert second.result.status_code == HTTPStatus.ACCEPTED
    assert second.task.task_id == first.task.task_id
    assert await read_events(db(stack)) == events_before
    assert await count_rows(db(stack), "memory_tasks") == 1


async def test_unconfirmed_cleanup_is_non_compliant_until_reconciled(
    stack: MemoryStack,
) -> None:
    stack.external.outcomes.extend([ExternalCleanup.UNCONFIRMED, ExternalCleanup.CONFIRMED])
    principal, _ = await _space_with_items(stack)
    task = (await _forget(stack, principal)).task
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.SUCCEEDED
    assert done.external_cleanup == ExternalCleanup.UNCONFIRMED
    processed = await stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="reconciler")
    assert processed == 1
    reconciled = await stack.services.consolidation.task(principal, task.task_id)
    assert reconciled is not None
    extensions = cast(dict[str, Any], reconciled["extensions"])
    extension = cast(dict[str, Any], extensions["com.omniagent.ars/memory"])
    assert extension["external_cleanup"] == "confirmed"
    assert extension["compliance"] == "compliant"
    assert len(stack.external.calls) == SECOND
    assert await stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="reconciler") == 0


async def test_external_failure_fails_task_without_result(stack: MemoryStack) -> None:
    stack.external.outcomes.append(RuntimeError("provider token leaked-123"))
    principal, _ = await _space_with_items(stack)
    task = (await _forget(stack, principal)).task
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.FAILED
    assert done.error_code == "forget_failed"
    assert done.result_ref is None


async def test_forget_requires_visible_space(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    with pytest.raises(SpaceNotFound):
        await _forget(stack, principal)
    await _space_with_items(stack)
    other = await caller_only_principal(caller=CALLER_B)
    with pytest.raises(SpaceNotFound):
        await _forget(stack, other)


async def test_export_artifact_contains_item_revision_and_provenance(
    stack: MemoryStack,
) -> None:
    principal, _ = await _space_with_items(stack, count=1, patch=True)
    accepted = await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    task = accepted.task
    assert accepted.result.status_code == HTTPStatus.ACCEPTED
    assert task.kind == TaskKind.EXPORT
    assert task.max_items == MAX_ITEMS
    assert task.external_cleanup == ExternalCleanup.NOT_REQUIRED
    with pytest.raises(ExportNotReady):
        await stack.services.consolidation.export_artifact(principal, task.task_id)
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.SUCCEEDED
    assert done.result_ref == f"/api/v1/callers/caller-a/memory/tasks/{task.task_id}/export"
    artifact = await stack.services.consolidation.export_artifact(principal, task.task_id)
    assert artifact is not None
    document = dict(artifact)
    assert document["schema_version"] == "1.0.0"
    assert document["space_id"] == SPACE
    assert document["generated_at"] == "2026-12-05T12:00:00Z"
    assert document["item_count"] == 1
    entry = cast(list[dict[str, Any]], document["items"])[0]
    assert entry["item"]["content"] == "记忆条目 0（已修订）"
    assert entry["item"]["provenance"][0]["source_kind"] == "episode"
    assert [revision["revision"] for revision in entry["revisions"]] == [1, 2]
    assert entry["revisions"][1]["content"] == "记忆条目 0（已修订）"
    assert entry["revisions"][0]["state"] == "superseded"


async def test_export_includes_active_and_invalidated_items_but_not_forgotten(
    stack: MemoryStack,
) -> None:
    principal, ids = await _space_with_items(stack, count=3)
    services = stack.services
    await services.items.patch(
        principal,
        ids[0],
        ItemPatch(
            expected_revision=1,
            reason="expire",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW - timedelta(seconds=1),
        ),
        idempotency_key="expire-0",
    )
    await services.items.delete(principal, ids[2], reason="gone", idempotency_key="delete-2")
    task = (
        await services.consolidation.export(
            principal, space_id=SPACE, max_items=MAX_ITEMS, idempotency_key="export-1"
        )
    ).task
    done = await services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.SUCCEEDED
    artifact = await services.consolidation.export_artifact(principal, task.task_id)
    entries = cast(list[dict[str, Any]], artifact["items"])
    assert sorted(entry["item"]["status"] for entry in entries) == ["active", "invalidated"]
    assert {UUID(str(entry["item"]["item_id"])) for entry in entries} == {ids[0], ids[1]}


async def test_export_over_item_limit_fails_without_artifact(stack: MemoryStack) -> None:
    principal, _ = await _space_with_items(stack)
    task = (
        await stack.services.consolidation.export(
            principal, space_id=SPACE, max_items=EXPORT_LIMIT, idempotency_key="export-1"
        )
    ).task
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.FAILED
    assert done.error_code == "export_limit_exceeded"
    assert await count_rows(db(stack), "memory_export_artifacts") == 0
    with pytest.raises(ExportNotReady):
        await stack.services.consolidation.export_artifact(principal, task.task_id)


async def test_export_over_byte_limit_fails_without_artifact(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    await seed_items(
        db(stack),
        CALLER_A,
        [ItemSeed(SPACE, BYTE_LIMIT_CONTENT, 1) for _ in range(BYTE_LIMIT_ITEMS)],
    )
    task = (
        await stack.services.consolidation.export(
            principal, space_id=SPACE, max_items=1000, idempotency_key="export-1"
        )
    ).task
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    assert done is not None
    assert done.status == TaskStatus.FAILED
    assert done.error_code == "export_limit_exceeded"
    assert await count_rows(db(stack), "memory_export_artifacts") == 0


async def test_export_artifact_is_unreadable_outside_owning_caller(stack: MemoryStack) -> None:
    principal, _ = await _space_with_items(stack, count=1)
    task = (
        await stack.services.consolidation.export(
            principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
        )
    ).task
    await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-1")
    other = await caller_only_principal(caller=CALLER_B)
    assert await stack.services.consolidation.task(other, task.task_id) is None
    with pytest.raises(TaskNotFound):
        await stack.services.consolidation.export_artifact(other, task.task_id)
    with pytest.raises(TaskNotFound):
        await stack.services.consolidation.export_artifact(other, UUID(int=0))


async def test_export_requires_active_visible_space(stack: MemoryStack) -> None:
    principal, _ = await _space_with_items(stack, count=1)
    with pytest.raises(SpaceNotFound):
        await stack.services.consolidation.export(
            principal, space_id="missing", max_items=10, idempotency_key="export-0"
        )
    await _forget(stack, principal)
    with pytest.raises(SpaceNotActive):
        await stack.services.consolidation.export(
            principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
        )


async def test_task_lease_blocks_other_workers_until_expiry(stack: MemoryStack) -> None:
    principal, _ = await _space_with_items(stack, count=1)
    task = (await _forget(stack, principal)).task
    unit_of_work = PostgresMemoryUnitOfWork(db(stack).app_factory)
    async with unit_of_work(CALLER_A) as tx:
        first = await tx.tasks.claim(
            CALLER_A, task.task_id, owner="worker-1", now=NOW, lease_seconds=LEASE_SECONDS
        )
        assert first is not None
        assert first.status == TaskStatus.RUNNING
        assert first.attempt == 1
        assert first.lease_epoch == 1
        assert first.fencing_epoch == 1
        assert (
            await tx.tasks.claim(
                CALLER_A, task.task_id, owner="worker-2", now=NOW, lease_seconds=LEASE_SECONDS
            )
            is None
        )
        with pytest.raises(StaleLease):
            await tx.tasks.finish(CALLER_A, _finished(first, "worker-2"), owner="worker-2")
    later = NOW + timedelta(seconds=LEASE_SECONDS * 2)
    async with unit_of_work(CALLER_A) as tx:
        second = await tx.tasks.claim(
            CALLER_A, task.task_id, owner="worker-2", now=later, lease_seconds=LEASE_SECONDS
        )
        assert second is not None
        assert second.attempt == SECOND
        assert second.lease_epoch == SECOND
        assert second.fencing_epoch == SECOND
        finished = _finished(second, "worker-2")
        await tx.tasks.finish(CALLER_A, finished, owner="worker-2")
    async with unit_of_work(CALLER_A) as tx:
        with pytest.raises(StaleLease):
            await tx.tasks.finish(CALLER_A, finished, owner="worker-1")
        stored = await tx.tasks.get(CALLER_A, task.task_id)
    assert stored is not None
    assert stored.status == TaskStatus.SUCCEEDED
    assert stored.lease_owner is None
