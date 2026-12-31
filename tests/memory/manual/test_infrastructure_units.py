"""基础设施单元：行值类型分支、缓存 LRU 与仓储 CAS 失败（真实 PostgreSQL）。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Any
from uuid import UUID

import pytest
from memory.manual.support import (
    CALLER_A,
    CALLER_B,
    NOW,
    MemoryStack,
    caller_only_principal,
    db,
    make_space,
    seed_revisions,
)

from ars.domains.memory.application.item_commands import ItemCreate
from ars.domains.memory.domain import (
    ExternalCleanup,
    ItemKind,
    MemoryScopeRef,
    Resolution,
    RevisionState,
    SearchPage,
    SpaceStatus,
)
from ars.domains.memory.domain.errors import (
    MemoryError,
    RevisionNotFound,
    SpaceUnavailable,
    TaskNotFound,
)
from ars.domains.memory.infrastructure import (
    InMemorySearchCache,
    PostgresMemoryUnitOfWork,
)
from ars.domains.memory.infrastructure._session import (
    datetime_value,
    int_value,
    json_object_value,
    optional_datetime,
    optional_int,
    optional_text,
    optional_uuid,
    text_value,
    uuid_value,
)

COUNT = 3
CAPACITY = 2
INVALIDATED = 2
NEXT_REVISION = 2

pytest_plugins = ["memory.manual.support"]


def test_row_value_helpers_reject_wrong_types() -> None:
    with pytest.raises(TypeError, match="name must be text"):
        text_value({"name": 1}, "name")
    with pytest.raises(TypeError, match="name must be text or null"):
        optional_text({"name": 1}, "name")
    with pytest.raises(TypeError, match="count must be an integer"):
        int_value({"count": True}, "count")
    with pytest.raises(TypeError, match="count must be an integer"):
        int_value({"count": "1"}, "count")
    with pytest.raises(TypeError, match="at must be a datetime"):
        datetime_value({"at": "2026-01-01"}, "at")
    with pytest.raises(TypeError, match="at must be a datetime or null"):
        optional_datetime({"at": "2026-01-01"}, "at")
    with pytest.raises(TypeError, match="id must be a UUID"):
        uuid_value({"id": "1"}, "id")
    with pytest.raises(TypeError, match="id must be a UUID"):
        optional_uuid({"id": "1"}, "id")
    with pytest.raises(TypeError, match="body must be a JSON object"):
        json_object_value({"body": "[1, 2]"}, "body")


def test_row_value_helpers_decode_json_text_and_nulls() -> None:
    at = datetime(2026, 12, 5, tzinfo=NOW.tzinfo)
    uid = UUID(int=7)
    row = {"name": "x", "opt": None, "count": None, "at": None, "id": None, "body": '{"a": 1}'}
    assert text_value(row, "name") == "x"
    assert optional_text(row, "opt") is None
    assert optional_int(row, "count") is None
    assert optional_datetime(row, "at") is None
    assert optional_uuid(row, "id") is None
    assert json_object_value(row, "body") == {"a": 1}
    assert int_value({"count": COUNT}, "count") == COUNT
    assert optional_int({"count": COUNT}, "count") == COUNT
    assert datetime_value({"at": at}, "at") == at
    assert optional_datetime({"at": at}, "at") == at
    assert uuid_value({"id": uid}, "id") == uid
    assert optional_uuid({"id": uid}, "id") == uid


def test_cache_rejects_invalid_capacity() -> None:
    with pytest.raises(ValueError, match="max_entries must be a positive integer"):
        InMemorySearchCache(max_entries=0)
    with pytest.raises(ValueError, match="max_entries must be a positive integer"):
        InMemorySearchCache(max_entries=True)


def _page(space_id: str = "space-1") -> SearchPage:
    return SearchPage(space_id, 1, ())


def test_cache_evicts_least_recently_used_entry() -> None:
    cache = InMemorySearchCache(max_entries=2)
    cache.put("a", _page())
    cache.put("b", _page())
    assert cache.get("a") is not None
    cache.put("c", _page())
    assert len(cache) == CAPACITY
    assert cache.get("b") is None
    assert cache.get("a") is not None
    assert cache.get("c") is not None


def test_cache_invalidate_space_respects_caller_and_clears_empty_pages() -> None:
    cache = InMemorySearchCache(max_entries=8)
    cache.put("a", SearchPage("space-1", 1, ()))
    cache.put("b", SearchPage("space-1", 1, ()))
    cache.put("c", SearchPage("space-2", 1, ()))
    assert cache.invalidate_space(CALLER_A, "space-1") == INVALIDATED
    assert len(cache) == 1
    assert cache.get("c") is not None
    assert cache.invalidate_space(CALLER_B, "space-2") == 1
    assert len(cache) == 0


async def _seed_item(stack: MemoryStack) -> tuple[Any, UUID]:
    principal = await caller_only_principal()
    services = stack.services
    await services.spaces.create(
        principal, space_id="space-1", retention_days=None, idempotency_key="space-1"
    )
    created = await services.items.create(
        principal,
        ItemCreate(
            space_id="space-1",
            kind=ItemKind.SEMANTIC,
            content="正文",
            valid_from=NOW,
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    return principal, UUID(str(created.body["item_id"]))


@pytest.mark.asyncio
async def test_item_and_space_repositories_reject_stale_cas(stack: MemoryStack) -> None:
    principal, item_id = await _seed_item(stack)
    uow = PostgresMemoryUnitOfWork(db(stack).app_factory)
    async with uow(CALLER_A) as tx:
        item = await tx.items.get_for_update(CALLER_A, item_id, visibility=MemoryScopeRef())
        assert item is not None
        with pytest.raises(MemoryError, match="revision changed"):
            await tx.items.update(replace(item, revision=9), expected_revision=99)
        space = await tx.spaces.get_for_update(CALLER_A, "space-1")
        assert space is not None
        with pytest.raises(SpaceUnavailable):
            await tx.spaces.update(space, expected_revision=99)
    assert principal.caller == CALLER_A


@pytest.mark.asyncio
async def test_revision_and_task_repositories_report_missing_rows(stack: MemoryStack) -> None:
    _, item_id = await _seed_item(stack)
    uow = PostgresMemoryUnitOfWork(db(stack).app_factory)
    async with uow(CALLER_A) as tx:
        with pytest.raises(RevisionNotFound):
            await tx.revisions.update_state(
                CALLER_A,
                item_id,
                99,
                state=RevisionState.SUPERSEDED,
                resolution=Resolution.ACCEPTED,
            )
        with pytest.raises(TaskNotFound):
            await tx.tasks.set_external_cleanup(
                CALLER_A,
                UUID(int=0),
                external_cleanup=ExternalCleanup.CONFIRMED,
                now=NOW,
            )
        assert await tx.revisions.next_revision(CALLER_A, item_id) == NEXT_REVISION
        assert await tx.revisions.revisions_for_items(CALLER_A, []) == {}
        assert await tx.items.provenance_for_items(CALLER_A, []) == {}
        provenance = await tx.items.provenance_for_items(CALLER_A, [item_id])
        assert set(provenance) == {item_id}


@pytest.mark.asyncio
async def test_revision_repository_queries_page_size_plus_one_not_full_history(
    stack: MemoryStack,
) -> None:
    _, item_id = await _seed_item(stack)
    await seed_revisions(db(stack), CALLER_A, "space-1", item_id, total=5)
    uow = PostgresMemoryUnitOfWork(db(stack).app_factory)
    async with uow(CALLER_A) as tx:
        first_page = await tx.revisions.list_page(CALLER_A, item_id, after_revision=0, page_size=2)
        assert [revision.revision for revision in first_page] == [1, 2, 3]
        next_page = await tx.revisions.list_page(CALLER_A, item_id, after_revision=3, page_size=2)
        assert [revision.revision for revision in next_page] == [4, 5]
        after_end = await tx.revisions.list_page(CALLER_A, item_id, after_revision=5, page_size=2)
        assert after_end == ()
        head = await tx.revisions.first(CALLER_A, item_id)
        assert head is not None and head.revision == 1
        assert await tx.revisions.first(CALLER_A, UUID(int=0)) is None


@pytest.mark.asyncio
async def test_space_repository_loads_by_id_and_missing(stack: MemoryStack) -> None:
    await _seed_item(stack)
    uow = PostgresMemoryUnitOfWork(db(stack).app_factory)
    async with uow(CALLER_A) as tx:
        found = await tx.spaces.get(CALLER_A, "space-1")
        assert found is not None and found.status is SpaceStatus.ACTIVE
        assert await tx.spaces.get(CALLER_A, "absent") is None
        assert await tx.spaces.get_for_update(CALLER_A, "absent") is None


def test_make_space_defaults_to_active() -> None:
    space = make_space(CALLER_B, "space-9")
    assert space.status is SpaceStatus.ACTIVE
    assert space.forgotten_at is None


@pytest.mark.asyncio
async def test_list_active_for_update_returns_only_active_items(stack: MemoryStack) -> None:
    principal, item_id = await _seed_item(stack)
    await stack.services.items.delete(principal, item_id, reason="gone", idempotency_key="d")
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(CALLER_A) as tx:
        assert await tx.items.list_active_for_update(CALLER_A, "space-1") == ()
        unforgotten = await tx.items.list_unforgotten_for_update(CALLER_A, "space-1")
    assert unforgotten == ()
