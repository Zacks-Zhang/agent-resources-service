"""SearchService：FTS 与 scope/valid/tombstone 过滤下推；缓存键含 authz 与完整 scope。"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import (
    CALLER_A,
    CALLER_B,
    IDP,
    ISSUER,
    NOW,
    ActorIdentity,
    ItemSeed,
    MemoryStack,
    actor_principal,
    caller_only_principal,
    db,
    make_identity,
    seed_items,
    seed_space,
    with_scope_ref,
)

from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application.item_commands import ItemCreate, ItemPatch
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.domain import ItemKind, SearchQuery
from ars.domains.memory.domain.errors import ScopeViolation, SpaceNotFound

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
TOP_K = 3
PUTS_AFTER_NEW_CREDENTIAL = 2
DISTRACTORS = 100
USER_FILTER = {"issuer": IDP, "subject": "user-a"}
SESSION_FILTER = {"issuer": ISSUER, "id": "session-user-a", "epoch": "7"}


async def _search(stack: MemoryStack, principal: MemoryPrincipal, **changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "space_id": SPACE,
        "as_of": None,
        "valid_only": False,
        "top_k": TOP_K,
        "query": None,
        "kind": None,
        "user": None,
        "agent": None,
        "session": None,
        **changes,
    }
    request = SearchRequest(
        **fields,
    )
    return dict(await stack.services.search.search(principal, request))


async def _space(stack: MemoryStack, principal: MemoryPrincipal) -> None:
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )


def _matches(prefix: str, count: int, importance: int) -> list[ItemSeed]:
    return [
        ItemSeed(SPACE, f"needle {prefix} {index}", importance, valid_until=None)
        for index in range(count)
    ]


def _distractors() -> list[ItemSeed]:
    return [ItemSeed(SPACE, f"filler note {index}", 100) for index in range(DISTRACTORS)]


async def _seed_matches(stack: MemoryStack, identity: ActorIdentity) -> tuple[UUID, ...]:
    return await seed_items(
        db(stack),
        CALLER_A,
        [*_distractors(), *_matches("alpha", TOP_K, 1)],
        scope_columns=with_scope_ref(identity),
    )


async def test_fts_and_scope_filters_are_pushed_down_before_top_k(
    stack: MemoryStack,
) -> None:
    identity = make_identity()
    principal = await actor_principal(identity)
    await _space(stack, principal)
    ids = await _seed_matches(stack, identity)
    matching_ids = set(ids[DISTRACTORS:])
    other_user = make_identity(replace(identity.spec, user_subject="user-b"))
    await seed_items(
        db(stack),
        CALLER_A,
        _matches("other-user", 2, 100),
        scope_columns=with_scope_ref(other_user),
    )
    await seed_space(db(stack), CALLER_B)
    await seed_items(
        db(stack),
        CALLER_B,
        _matches("other-caller", 2, 100),
        scope_columns=with_scope_ref(identity),
    )
    page = await _search(stack, principal, query="needle")
    assert page["space_id"] == SPACE
    assert page["space_revision"] == 1
    assert {UUID(item["item_id"]) for item in page["items"]} == matching_ids
    assert len(page["items"]) == TOP_K
    assert all(item["content"].startswith("needle alpha") for item in page["items"])


async def test_narrowing_only_accepts_the_verified_actor_dimensions(stack: MemoryStack) -> None:
    identity = make_identity()
    principal = await actor_principal(identity)
    await _space(stack, principal)
    await _seed_matches(stack, identity)
    narrowed = await _search(stack, principal, query="needle", user=USER_FILTER)
    assert len(narrowed["items"]) == TOP_K
    by_session = await _search(
        stack, principal, query="needle", session=SESSION_FILTER, user=USER_FILTER
    )
    assert len(by_session["items"]) == TOP_K
    with pytest.raises(ScopeViolation):
        await _search(stack, principal, query="needle", user={"issuer": IDP, "subject": "user-b"})
    with pytest.raises(ScopeViolation):
        await _search(
            stack,
            principal,
            query="needle",
            session={**SESSION_FILTER, "epoch": "8"},
        )
    with pytest.raises(ScopeViolation):
        await _search(
            stack, principal, query="needle", agent={"issuer": ISSUER, "id": "agent-other"}
        )


async def test_caller_only_principal_cannot_narrow_or_see_actor_items(
    stack: MemoryStack,
) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    identity = make_identity()
    await _seed_matches(stack, identity)
    own_ids = await seed_items(db(stack), CALLER_A, _matches("caller-level", 1, 5))
    page = await _search(stack, principal, query="needle")
    assert {UUID(item["item_id"]) for item in page["items"]} == set(own_ids)
    with pytest.raises(ScopeViolation):
        await _search(stack, principal, query="needle", user=USER_FILTER)


async def test_kind_and_valid_only_filters_apply_in_sql(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    ids = await seed_items(
        db(stack),
        CALLER_A,
        [
            ItemSeed(SPACE, "needle semantic", 10),
            ItemSeed(SPACE, "needle episodic", 10, kind="episodic"),
            ItemSeed(SPACE, "needle expired", 10, valid_until=NOW - timedelta(hours=12)),
        ],
    )
    page = await _search(stack, principal, query="needle", kind=ItemKind.EPISODIC)
    assert [UUID(item["item_id"]) for item in page["items"]] == [ids[1]]
    valid = await _search(stack, principal, query="needle", valid_only=True, as_of=NOW, top_k=10)
    assert {UUID(item["item_id"]) for item in valid["items"]} == {ids[0], ids[1]}
    everything = await _search(stack, principal, query="needle", top_k=10)
    assert {UUID(item["item_id"]) for item in everything["items"]} == set(ids)
    with pytest.raises(ValueError):
        SearchQuery(SPACE, as_of=None, valid_only=True, top_k=TOP_K, query=None, kind=None)
    with pytest.raises(ValueError):
        SearchQuery(SPACE, as_of=NOW, valid_only=False, top_k=TOP_K, query=None, kind=None)


async def test_cache_hits_for_same_context_and_misses_for_other_authorization(
    stack: MemoryStack,
) -> None:
    identity = make_identity()
    principal = await actor_principal(identity)
    await _space(stack, principal)
    await _seed_matches(stack, identity)
    first = await _search(stack, principal, query="needle")
    second = await _search(stack, principal, query="needle")
    assert second == first
    assert stack.cache.hits == 1
    assert stack.cache.puts == 1
    re_credentialed = await actor_principal(identity, credential="sha256:" + "a" * 64)
    third = await _search(stack, re_credentialed, query="needle")
    assert third["items"] == first["items"]
    assert stack.cache.hits == 1
    assert stack.cache.puts == PUTS_AFTER_NEW_CREDENTIAL
    assert stack.cache.keys[0] != stack.cache.keys[1]


async def test_cache_is_bypassed_after_item_writes(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    ids = []
    for index in range(2):
        created = await stack.services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content=f"needle alpha {index}",
                valid_from=NOW,
                valid_until=None,
                importance=5,
            ),
            idempotency_key=f"seed-{index}",
        )
        ids.append(UUID(str(created.body["item_id"])))
    await _search(stack, principal, query="needle")
    await stack.services.items.delete(principal, ids[0], reason="gone", idempotency_key="delete-1")
    after_delete = await _search(stack, principal, query="needle")
    assert [UUID(item["item_id"]) for item in after_delete["items"]] == [ids[1]]
    created = await stack.services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="needle fresh",
            valid_from=NOW,
            valid_until=None,
            importance=5,
        ),
        idempotency_key="item-fresh",
    )
    after_create = await _search(stack, principal, query="needle")
    assert {UUID(item["item_id"]) for item in after_create["items"]} == {
        ids[1],
        UUID(str(created.body["item_id"])),
    }


async def test_forgotten_space_returns_empty_page_without_caching(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    await stack.services.items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="needle alpha 0",
            valid_from=NOW,
            valid_until=None,
            importance=5,
        ),
        idempotency_key="seed-0",
    )
    await _search(stack, principal, query="needle")
    revision_before = cast(int, (await stack.services.spaces.get(principal, SPACE))["revision"])
    await stack.services.consolidation.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    puts_before = stack.cache.puts
    page = await _search(stack, principal, query="needle")
    assert page["items"] == []
    assert page["space_revision"] == revision_before + 1
    assert stack.cache.puts == puts_before
    assert stack.cache.invalidations[-1] == (CALLER_A, SPACE)


async def test_missing_space_is_not_found(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    with pytest.raises(SpaceNotFound):
        await _search(stack, principal)


async def test_invalidated_item_never_reappears_in_normal_search_after_cache_warm(
    stack: MemoryStack,
) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    ids = []
    for content, importance, key in (
        ("needle invalidated target", 9, "target"),
        ("needle control stays visible", 5, "control"),
    ):
        created = await stack.services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content=content,
                valid_from=NOW - timedelta(minutes=5),
                valid_until=None,
                importance=importance,
            ),
            idempotency_key=key,
        )
        ids.append(UUID(str(created.body["item_id"])))
    target_id, control_id = ids

    warm = await _search(stack, principal, query="needle", top_k=10)
    assert {UUID(item["item_id"]) for item in warm["items"]} == {target_id, control_id}
    assert await _search(stack, principal, query="needle", top_k=10) == warm
    revision_before = cast(int, (await stack.services.spaces.get(principal, SPACE))["revision"])
    assert warm["space_revision"] == revision_before
    assert (stack.cache.hits, stack.cache.puts) == (1, 1)

    patched = await stack.services.items.patch(
        principal,
        target_id,
        ItemPatch(expected_revision=1, reason="invalidate", valid_until=NOW),
        idempotency_key="invalidate-target",
    )
    assert (patched.body["status"], patched.body["revision"]) == ("invalidated", 2)
    fetched = await stack.services.items.get(principal, target_id)
    assert (fetched["status"], fetched["revision"]) == ("invalidated", 2)
    revision_after = cast(int, (await stack.services.spaces.get(principal, SPACE))["revision"])
    assert revision_after == revision_before + 1
    puts_before, hits_before = stack.cache.puts, stack.cache.hits
    keys_before = tuple(stack.cache.keys)

    with_query = await _search(stack, principal, query="needle", valid_only=False, top_k=10)
    without_query = await _search(stack, principal, query=None, valid_only=False, top_k=10)
    valid_only = await _search(
        stack,
        principal,
        query="needle",
        valid_only=True,
        as_of=NOW - timedelta(minutes=1),
        top_k=10,
    )
    for page in (with_query, without_query, valid_only):
        assert [UUID(item["item_id"]) for item in page["items"]] == [control_id]
        assert page["space_revision"] == revision_after
    assert (stack.cache.puts, stack.cache.hits) == (puts_before + 3, hits_before)
    assert all(key not in keys_before for key in stack.cache.keys[puts_before:])

    replayed = await _search(stack, principal, query="needle", valid_only=False, top_k=10)
    assert replayed == with_query
    assert stack.cache.hits == hits_before + 1
