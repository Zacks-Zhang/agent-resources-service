"""应用层单元：幂等记录还原、任务后台调度、失败路径、视图分支与无审计轨迹的 item。"""

from __future__ import annotations

import asyncio
import copy
import logging
from dataclasses import replace
from datetime import timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import (
    CALLER_A,
    NOW,
    ItemSeed,
    MemoryStack,
    build_stack,
    caller_only_principal,
    db,
    seed_items,
)
from sqlalchemy import text

from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application import services as services_module
from ars.domains.memory.application.consolidation import ConsolidationService
from ars.domains.memory.application.item_commands import (
    UNSET,
    ItemCreate,
    ItemPatch,
    RevisionResolve,
    ensure_window,
    item_payload,
    optional_time,
    patched_status,
)
from ars.domains.memory.application.item_history import item_space_id
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.application.unit_of_work import (
    CommandResult,
    ensure_idempotency_key,
    stored_error,
)
from ars.domains.memory.application.views import _lease_view, task_error_view, task_view
from ars.domains.memory.domain import (
    ExternalCleanup,
    ItemKind,
    ItemStatus,
    MemoryItem,
    MemoryScopeRef,
    MemoryTask,
    Resolution,
    TaskKind,
    TaskStatus,
)
from ars.domains.memory.domain.errors import (
    ExportNotReady,
    IdempotencyKeyRequired,
    InvalidRequest,
    ItemNotFound,
    MemoryError,
    RevisionConflict,
    SpaceNotActive,
    SpaceNotFound,
    SpaceUnavailable,
    TaskNotFound,
)
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork

pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
DIGEST = "sha256:" + "b" * 64


def test_ensure_idempotency_key_rejects_missing_and_malformed() -> None:
    with pytest.raises(IdempotencyKeyRequired):
        ensure_idempotency_key(None)
    with pytest.raises(InvalidRequest):
        ensure_idempotency_key("has space")
    assert ensure_idempotency_key("k:1") == "k:1"


def test_stored_error_restores_conflict_or_generic_memory_error() -> None:
    body = {
        "code": "revision_conflict",
        "extensions": {"com.omniagent.ars/memory": {"current_revision": 2}},
    }
    conflict = stored_error(CommandResult(409, body, True))
    assert isinstance(conflict, RevisionConflict)
    assert conflict.details == {"current_revision": 2}
    other = stored_error(CommandResult(409, {"code": "other", "extensions": "bad"}, True))
    assert isinstance(other, MemoryError) and not isinstance(other, RevisionConflict)
    assert stored_error(CommandResult(200, {"code": "revision_conflict"}, True)) is None


def test_item_command_helpers_validate_windows_and_payloads() -> None:
    with pytest.raises(InvalidRequest):
        ensure_window(NOW, NOW)
    assert optional_time(None) is None
    assert optional_time(NOW) == "2026-12-05T12:00:00Z"
    assert patched_status(None, NOW) is ItemStatus.ACTIVE
    assert patched_status(NOW, NOW) is ItemStatus.INVALIDATED
    assert UNSET is not None
    payload = item_payload(
        replace(_seed_item(), content="x"),
        change_type=__import__(
            "ars.domains.memory.domain", fromlist=["ChangeType"]
        ).ChangeType.CREATE,
    )
    assert payload["change_type"] == "create"
    assert "content" not in payload


def _seed_item() -> Any:
    return MemoryItem(
        caller=CALLER_A,
        space_id=SPACE,
        item_id=UUID(int=1),
        kind=ItemKind.SEMANTIC,
        content="x",
        scope=MemoryScopeRef(),
        valid_from=NOW,
        valid_until=None,
        importance=1,
        status=ItemStatus.ACTIVE,
        revision=1,
        observed_at=NOW,
        created_at=NOW,
        updated_at=NOW,
    )


def test_views_render_lease_errors_and_reject_incomplete_leases() -> None:
    task = _running_task()
    view = task_view(task)
    lease = cast(dict[str, Any], view["lease"])
    assert lease["lease_owner"] == "worker-1"
    assert view["started_at"] == "2026-12-05T12:00:00Z"
    broken = copy.copy(task)
    object.__setattr__(broken, "heartbeat_at", None)
    with pytest.raises(ValueError, match="lease view requires a running task"):
        _lease_view(broken)
    failed = replace(
        task,
        status=TaskStatus.FAILED,
        lease_owner=None,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
        finished_at=NOW,
        error_code="forget_failed",
    )
    error = task_error_view(failed)
    assert error["code"] == "forget_failed"
    assert error["retryable"] is False
    assert "result_ref" not in task_view(failed)


def _running_task() -> Any:

    return MemoryTask(
        caller=CALLER_A,
        space_id=SPACE,
        task_id=UUID(int=2),
        kind=TaskKind.FORGET,
        status=TaskStatus.RUNNING,
        request_hash=DIGEST,
        owner_digest=DIGEST,
        authz_context_hash=DIGEST,
        attempt=1,
        deadline_at=NOW + timedelta(hours=1),
        lease_owner="worker-1",
        lease_epoch=1,
        fencing_epoch=1,
        acquired_at=NOW,
        lease_expires_at=NOW + timedelta(minutes=1),
        heartbeat_at=NOW,
        started_at=NOW,
        finished_at=None,
        external_cleanup=ExternalCleanup.PENDING_RECONCILIATION,
        result_ref=None,
        error_code=None,
        max_items=None,
        created_at=NOW,
        updated_at=NOW,
    )


@pytest.mark.asyncio
async def test_search_request_rejects_invalid_query_shape() -> None:
    with pytest.raises(InvalidRequest):
        SearchRequest(
            space_id="space-1",
            as_of=None,
            valid_only=True,
            top_k=10,
            query=None,
            kind=None,
            user=None,
            agent=None,
            session=None,
        ).to_query()


async def _seeded_space(stack: MemoryStack) -> MemoryPrincipal:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    return principal


@pytest.mark.asyncio
async def test_items_require_active_space(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(SpaceNotActive):
        await stack.services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content="late",
                valid_from=NOW,
                valid_until=None,
                importance=1,
            ),
            idempotency_key="late",
        )


@pytest.mark.asyncio
async def test_admin_cannot_operate_on_items_without_audit_trail(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    item_id = (await seed_items(db(stack), CALLER_A, [ItemSeed(SPACE, "no revisions", 1)]))[0]
    with pytest.raises(MemoryError):
        await stack.services.items.delete(principal, item_id, reason="x", idempotency_key="d")
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(CALLER_A) as tx:
        with pytest.raises(ItemNotFound):
            await item_space_id(tx, CALLER_A, item_id, visibility=None)


@pytest.mark.asyncio
async def test_forgotten_space_without_task_is_unavailable(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    async with db(stack).admin_engine.begin() as connection:
        await connection.execute(text("DELETE FROM memory.memory_tasks"))
    with pytest.raises(SpaceUnavailable):
        await stack.services.consolidation.forget(
            principal, space_id=SPACE, reason="again", idempotency_key="forget-2"
        )


@pytest.mark.asyncio
async def test_replayed_forget_with_missing_task_is_not_found(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    async with db(stack).admin_engine.begin() as connection:
        await connection.execute(text("DELETE FROM memory.memory_tasks"))
    with pytest.raises(TaskNotFound):
        await stack.services.consolidation.forget(
            principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
        )


@pytest.mark.asyncio
async def test_export_artifact_requires_succeeded_export_with_artifact(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    await stack.services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="exportable",
            valid_from=NOW,
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    forgotten = await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="later", idempotency_key="forget-9"
    )
    with pytest.raises(ExportNotReady):
        await stack.services.consolidation.export_artifact(principal, forgotten.task.task_id)


@pytest.mark.asyncio
async def test_export_artifact_missing_after_success_is_not_ready(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    accepted = await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    assert await stack.services.consolidation.run_once(CALLER_A, UUID(int=0), owner="w") is None
    done = await stack.services.consolidation.run_once(CALLER_A, accepted.task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.SUCCEEDED
    async with db(stack).admin_engine.begin() as connection:
        await connection.execute(text("DELETE FROM memory.memory_export_artifacts"))
    with pytest.raises(ExportNotReady):
        await stack.services.consolidation.export_artifact(principal, accepted.task.task_id)


@pytest.mark.asyncio
async def test_background_scheduler_runs_forget_and_swallows_runner_failures(
    memory_postgres: Any, caplog: pytest.LogCaptureFixture
) -> None:
    stack = build_stack(memory_postgres, schedule_background=True)
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    accepted = await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    for _ in range(50):
        task = await stack.services.consolidation.task(principal, accepted.task.task_id)
        if task is not None and task["status"] == "succeeded":
            break
        await asyncio.sleep(0.02)
    assert task is not None and task["status"] == "succeeded"

    async def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("runner exploded")

    stack.services.consolidation.run_once = explode
    with caplog.at_level(logging.WARNING, logger=services_module.__name__):
        cast(Any, stack.services).schedule(CALLER_A, UUID(int=0))
        for _ in range(50):
            if "memory background task" in caplog.text:
                break
            await asyncio.sleep(0.02)
    assert "memory background task" in caplog.text
    assert "runner exploded" not in caplog.text


@pytest.mark.asyncio
async def test_replayed_export_with_missing_task_is_not_found(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    async with db(stack).admin_engine.begin() as connection:
        await connection.execute(text("DELETE FROM memory.memory_tasks"))
    with pytest.raises(TaskNotFound):
        await stack.services.consolidation.export(
            principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
        )


@pytest.mark.asyncio
async def test_consolidation_without_scheduler_accepts_without_scheduling(
    stack: MemoryStack,
) -> None:
    service = ConsolidationService(
        uow=PostgresMemoryUnitOfWork(db(stack).app_factory),
        clock=stack.clock,
        cache=stack.cache,
        external=stack.external,
    )
    principal = await _seeded_space(stack)
    accepted = await service.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    assert accepted.task.status.value == "queued"
    assert await service.task(principal, accepted.task.task_id) is not None


def test_patch_request_mapping_keeps_explicit_importance() -> None:
    request = ItemPatch(expected_revision=1, reason="manual", importance=5).request_mapping()
    assert request == {"expected_revision": 1, "reason": "manual", "importance": 5}
    assert "valid_until" not in request


@pytest.mark.asyncio
async def test_same_key_forget_replay_returns_stored_task(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    first = await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    replay = await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    assert replay.result.replayed is True
    assert replay.task.task_id == first.task.task_id


@pytest.mark.asyncio
async def test_item_create_requires_visible_active_space(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    with pytest.raises(SpaceNotFound):
        await stack.services.items.create(
            principal,
            ItemCreate(
                space_id="absent",
                kind=ItemKind.SEMANTIC,
                content="x",
                valid_from=NOW,
                valid_until=None,
                importance=1,
            ),
            idempotency_key="absent",
        )
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(SpaceNotActive):
        await stack.services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content="x",
                valid_from=NOW,
                valid_until=None,
                importance=1,
            ),
            idempotency_key="late",
        )


@pytest.mark.asyncio
async def test_admin_patch_in_forgotten_space_is_not_found(stack: MemoryStack) -> None:
    principal = await _seeded_space(stack)
    created = await stack.services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="x",
            valid_from=NOW,
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    item_id = UUID(str(created.body["item_id"]))
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(ItemNotFound):
        await stack.services.items.patch(
            principal,
            item_id,
            ItemPatch(expected_revision=1, reason="late", content="y"),
            idempotency_key="late",
        )


@pytest.mark.asyncio
async def test_accepting_competing_revision_on_invalidated_item_is_not_found(
    stack: MemoryStack,
) -> None:
    principal = await _seeded_space(stack)
    created = await stack.services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="v1",
            valid_from=NOW - timedelta(days=1),
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    item_id = UUID(str(created.body["item_id"]))
    await stack.services.items.patch(
        principal,
        item_id,
        ItemPatch(expected_revision=1, reason="current", content="v2"),
        idempotency_key="current",
    )
    with pytest.raises(RevisionConflict):
        await stack.services.items.patch(
            principal,
            item_id,
            ItemPatch(expected_revision=1, reason="late", content="competing"),
            idempotency_key="stale",
        )
    await stack.services.items.patch(
        principal,
        item_id,
        ItemPatch(expected_revision=2, reason="expire", valid_until=NOW),
        idempotency_key="expire",
    )
    assert (await stack.services.items.get(principal, item_id))["status"] == "invalidated"
    with pytest.raises(ItemNotFound):
        await stack.services.items.resolve(
            principal,
            item_id,
            RevisionResolve(
                revision=3,
                resolution=Resolution.ACCEPTED,
                expected_current_revision=3,
                reason="accept on invalidated",
            ),
            idempotency_key="resolve",
        )
