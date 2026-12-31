"""features/memory/manual_memory.feature 的步骤：真实 PostgreSQL + 真实应用服务。"""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from memory.manual.runtime import MemoryPostgres, caller_transaction
from memory.manual.support import (
    CALLER_A,
    NOW,
    ActorSpec,
    ItemSeed,
    LoopRunner,
    MemoryStack,
    actor_principal,
    api_headers,
    build_api_harness,
    build_stack,
    caller_only_principal,
    make_identity,
    read_events,
    seed_items,
    seed_revisions,
    with_scope_ref,
)
from pytest_bdd import given, then, when
from sqlalchemy import text

from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import (
    ItemCreate,
    ItemPatch,
    ProvenanceSpec,
    RevisionResolve,
)
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.application.unit_of_work import (
    CommandResult,
    IdempotentCommand,
    execute_idempotent,
)
from ars.domains.memory.domain import (
    ActorKind,
    ExternalCleanup,
    ItemKind,
    ProvenanceKind,
    Resolution,
    ScopeViolation,
    Sensitivity,
)
from ars.domains.memory.domain.errors import (
    ExportNotReady,
    IdempotencyConflict,
    ItemNotFound,
    MemoryError,
    RevisionConflict,
    TaskNotFound,
)
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.kernel.events.models import digest

SPACE = "space-1"
OTHER_SPACE = "space-2"
TOP_K = 3
CAPABILITIES_MAX_TOP_K = 100
DISTRACTORS = 100
REVISION_2 = 2
REVISION_3 = 3
REVISION_4 = 4
REVISION_5 = 5
FORGOTTEN_REVISION = 2
WARM_ITEMS = 2
PAGED_REVISIONS = 205
PUTS_AFTER_OTHER_CALLER = 2
PUTS_AFTER_RELOGIN = 3
PUTS_AFTER_FORGET = 1
OCCURRED = "2026-11-25T12:00:00Z"
OBSERVED = "2026-12-05T12:00:00Z"
IDP = "https://idp.example"
ISSUER = "https://issuer.example"
USER_A = {"issuer": IDP, "subject": "user-a"}
USER_B = {"issuer": IDP, "subject": "user-b"}
EPISODE_CONTENT = "用户希望每周一早上汇总待办。"
ITEM_CONTENTS = ["来自对话的记忆", "来自对话的记忆（修订）"]
ITEM_EVENT_TYPES = ["memory.item.created", "memory.item.updated"]
SPACE_EVENT_TYPES = [
    "memory.space.created",
    "memory.episode.appended",
    "memory.episode.appended",
]
CONFLICT_DETAILS = {"current_revision": REVISION_2, "competing_revision": REVISION_3}


@pytest.fixture
def memory_runner(clean_memory: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


@pytest.fixture
def memory_world(memory_runner: Any, memory_postgres: MemoryPostgres) -> dict[str, Any]:
    return {
        "memory_runner": memory_runner,
        "stack": build_stack(memory_postgres),
        "postgres": memory_postgres,
    }


def _run(memory_world: dict[str, Any], coroutine: Any) -> Any:
    return memory_world["memory_runner"].run(coroutine)


def _stack(memory_world: dict[str, Any]) -> MemoryStack:
    return memory_world["stack"]


def _services(memory_world: dict[str, Any]) -> Any:
    return memory_world["stack"].services


def _admin(memory_world: dict[str, Any]) -> MemoryPrincipal:
    if "admin" not in memory_world:
        memory_world["admin"] = _run(memory_world, caller_only_principal())
    return memory_world["admin"]


def _search(memory_world: dict[str, Any], principal: MemoryPrincipal, **changes: Any) -> Any:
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
    return _run(
        memory_world, _services(memory_world).search.search(principal, SearchRequest(**fields))
    )


async def _append_episode(stack: MemoryStack, principal: MemoryPrincipal, *, key: str) -> Any:
    return await stack.services.episodes.append(
        principal,
        EpisodeAppend(
            space_id=SPACE,
            actor_kind=ActorKind.USER,
            actor_ref="user-1",
            occurred_at=NOW.replace(month=11, day=25),
            source_ref="chat://room/1#m1",
            sensitivity=Sensitivity.NORMAL,
            content=EPISODE_CONTENT,
        ),
        idempotency_key=key,
    )


async def _create_item(
    memory_world: dict[str, Any],
    principal: MemoryPrincipal,
    *,
    key: str,
    content: str,
    provenance: Any = (),
) -> Any:
    return await _services(memory_world).items.create(
        principal,
        ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content=content,
            valid_from=NOW,
            valid_until=None,
            importance=10,
            provenance=provenance,
        ),
        idempotency_key=key,
    )


def _remember_item(memory_world: dict[str, Any], body: Any) -> UUID:
    item_id = UUID(str(body["item_id"]))
    memory_world["item_id"] = item_id
    return item_id


async def _tombstone_sql(postgres: MemoryPostgres, item_id: UUID) -> None:
    """直接 SQL tombstone（无 revision 行），用于检索排除用例。"""

    async with caller_transaction(postgres.app_factory, CALLER_A) as session:
        await session.execute(
            text(
                "UPDATE memory.memory_items SET status = 'forgotten', tombstoned_at = :now "
                "WHERE item_id = :item_id"
            ),
            {"now": NOW, "item_id": item_id},
        )


def _revisions(memory_world: dict[str, Any], item_id: UUID) -> list[dict[str, Any]]:
    result = _run(
        memory_world, _services(memory_world).items.revisions(_admin(memory_world), item_id)
    )
    return list(result["revisions"])


@given("a memory space owned by caller A")
def space_owned_by_caller_a(memory_world: dict[str, Any]) -> None:
    admin = _admin(memory_world)
    _run(
        memory_world,
        _services(memory_world).spaces.create(
            admin, space_id=SPACE, retention_days=None, idempotency_key="space-1"
        ),
    )
    memory_world["episode"] = _run(
        memory_world, _append_episode(_stack(memory_world), admin, key="episode-1")
    ).body


@given("a memory item at revision 2")
def item_at_revision_2(memory_world: dict[str, Any]) -> None:
    space_owned_by_caller_a(memory_world)
    admin = _admin(memory_world)
    created = _run(
        memory_world, _create_item(memory_world, admin, key="item-1", content="偏好中文回复")
    ).body
    item_id = _remember_item(memory_world, created)
    _run(
        memory_world,
        _services(memory_world).items.patch(
            admin,
            item_id,
            ItemPatch(expected_revision=1, reason="first correction", content="偏好英文回复"),
            idempotency_key="patch-1",
        ),
    )


@given("items in several scopes, kinds and valid time windows")
def items_in_several_scopes(memory_world: dict[str, Any]) -> None:
    identity = make_identity()
    principal = _run(memory_world, actor_principal(identity))
    memory_world["actor"] = principal
    _run(
        memory_world,
        _services(memory_world).spaces.create(
            principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
        ),
    )
    matching = [ItemSeed(SPACE, f"needle alpha {index}", 1) for index in range(TOP_K)]
    distractors = [ItemSeed(SPACE, f"filler {index}", 100) for index in range(DISTRACTORS)]
    columns = with_scope_ref(identity)
    ids = _run(
        memory_world,
        seed_items(
            memory_world["postgres"],
            CALLER_A,
            [*distractors, *matching],
            scope_columns=columns,
        ),
    )
    memory_world["matching_ids"] = set(ids[DISTRACTORS:])
    other_user = make_identity(ActorSpec(user_subject="user-b"))
    _run(
        memory_world,
        seed_items(
            memory_world["postgres"],
            CALLER_A,
            [ItemSeed(SPACE, "needle other user", 100)],
            scope_columns=with_scope_ref(other_user),
        ),
    )
    expired_id = _run(
        memory_world,
        seed_items(
            memory_world["postgres"],
            CALLER_A,
            [ItemSeed(SPACE, "needle expired", 100, valid_until=NOW - timedelta(hours=12))],
            scope_columns=columns,
        ),
    )[0]
    tombstoned_id = _run(
        memory_world,
        seed_items(
            memory_world["postgres"],
            CALLER_A,
            [ItemSeed(SPACE, "needle tombstoned", 100)],
            scope_columns=columns,
        ),
    )[0]
    _run(memory_world, _tombstone_sql(memory_world["postgres"], tombstoned_id))
    memory_world["excluded_ids"] = {expired_id, tombstoned_id}


@given("caller A and caller B use the same user id in spaces with the same id")
def same_user_in_two_callers(memory_world: dict[str, Any]) -> None:
    space_owned_by_caller_a(memory_world)
    admin = _admin(memory_world)
    _remember_item(
        memory_world,
        _run(
            memory_world, _create_item(memory_world, admin, key="item-1", content="caller A only")
        ).body,
    )
    accepted = _run(
        memory_world,
        _services(memory_world).consolidation.export(
            admin, space_id=SPACE, max_items=10, idempotency_key="export-1"
        ),
    )
    memory_world["task_id"] = accepted.task.task_id
    memory_world["actor"] = _run(memory_world, actor_principal(make_identity()))
    _run(
        memory_world,
        seed_items(
            memory_world["postgres"],
            CALLER_A,
            [ItemSeed(SPACE, f"needle alpha {index}", 1) for index in range(TOP_K)],
            scope_columns=with_scope_ref(make_identity()),
        ),
    )
    memory_world["caller_b"] = _run(
        memory_world, actor_principal(make_identity(ActorSpec(caller_id="caller-b")))
    )
    _run(
        memory_world,
        _services(memory_world).spaces.create(
            memory_world["caller_b"],
            space_id=SPACE,
            retention_days=None,
            idempotency_key="space-b",
        ),
    )


@given("a space with items and a warm search cache")
def space_with_warm_cache(memory_world: dict[str, Any]) -> None:
    space_owned_by_caller_a(memory_world)
    admin = _admin(memory_world)
    ids = []
    for index in range(WARM_ITEMS):
        body = _run(
            memory_world,
            _create_item(memory_world, admin, key=f"item-{index}", content=f"可检索记忆 {index}"),
        ).body
        ids.append(UUID(str(body["item_id"])))
    memory_world["item_ids"] = ids
    assert len(_search(memory_world, admin)["items"]) == WARM_ITEMS
    assert _stack(memory_world).cache.puts == 1


@given("a space with items, revisions and provenance")
def space_with_revisions(memory_world: dict[str, Any]) -> None:
    space_owned_by_caller_a(memory_world)
    admin = _admin(memory_world)
    provenance = (
        ProvenanceSpec(
            source_kind=ProvenanceKind.EPISODE,
            source_ref="chat://room/1#m1",
            episode_id=UUID(str(memory_world["episode"]["episode_id"])),
        ),
    )
    created = _run(
        memory_world,
        _create_item(
            memory_world, admin, key="item-1", content="带来源的记忆", provenance=provenance
        ),
    ).body
    item_id = _remember_item(memory_world, created)
    _run(
        memory_world,
        _services(memory_world).items.patch(
            admin,
            item_id,
            ItemPatch(expected_revision=1, reason="second version", content="带来源的记忆（修订）"),
            idempotency_key="patch-1",
        ),
    )


@when("caller A appends an episode that occurred in the past")
def append_past_episode(memory_world: dict[str, Any]) -> None:
    memory_world["episode"] = _run(
        memory_world,
        _append_episode(_stack(memory_world), _admin(memory_world), key="episode-past"),
    ).body


@when("caller A creates a memory item with provenance pointing at an episode")
def create_item_with_provenance(memory_world: dict[str, Any]) -> None:
    provenance = (
        ProvenanceSpec(
            source_kind=ProvenanceKind.EPISODE,
            source_ref="chat://room/1#m1",
            episode_id=UUID(str(memory_world["episode"]["episode_id"])),
        ),
    )
    body = _run(
        memory_world,
        _create_item(
            memory_world,
            _admin(memory_world),
            key="item-provenance",
            content="来自对话的记忆",
            provenance=provenance,
        ),
    ).body
    memory_world["item"] = body
    _remember_item(memory_world, body)


@when("the item is patched with expected revision 1")
def patch_with_stale_revision(memory_world: dict[str, Any]) -> None:
    with pytest.raises(RevisionConflict) as caught:
        _run(
            memory_world,
            _services(memory_world).items.patch(
                _admin(memory_world),
                memory_world["item_id"],
                ItemPatch(expected_revision=1, reason="stale edit", content="迟到的人工修改"),
                idempotency_key="patch-stale",
            ),
        )
    memory_world["conflict"] = caught.value


@when("caller A searches with a narrowing user filter and a text query")
def search_with_narrowing(memory_world: dict[str, Any]) -> None:
    memory_world["page"] = _search(
        memory_world, memory_world["actor"], query="needle", user=USER_A, valid_only=True, as_of=NOW
    )


@when("caller B reads caller A's space, episode, item or task")
def caller_b_reads_caller_a(memory_world: dict[str, Any]) -> None:
    other = memory_world["caller_b"]
    services = _services(memory_world)
    missing = UUID(int=0)
    reads = {
        "space": lambda: services.spaces.get(other, SPACE),
        "space_absent": lambda: services.spaces.get(other, "absent-space"),
        "episode": lambda: services.episodes.get(other, memory_world["episode"]["episode_id"]),
        "episode_absent": lambda: services.episodes.get(other, missing),
        "item": lambda: services.items.get(other, memory_world["item_id"]),
        "item_absent": lambda: services.items.get(other, missing),
        "task": lambda: services.consolidation.task(other, memory_world["task_id"]),
        "task_absent": lambda: services.consolidation.task(other, missing),
    }
    memory_world["outcomes"] = {name: _capture(memory_world, read) for name, read in reads.items()}


def _capture(memory_world: dict[str, Any], read: Any) -> str:
    """把读取结果或抛出的 MemoryError 归一为可比较的结果标记。"""

    try:
        result = _run(memory_world, read())
    except MemoryError as error:
        return f"{error.status_code}:{error.code}"
    if result is None:
        return "none"
    return "visible"


@when("the space is forgotten")
def forget_space(memory_world: dict[str, Any]) -> None:
    memory_world["revision_before"] = _run(
        memory_world, _services(memory_world).spaces.get(_admin(memory_world), SPACE)
    )["revision"]
    memory_world["accepted"] = _run(
        memory_world,
        _services(memory_world).consolidation.forget(
            _admin(memory_world), space_id=SPACE, reason="user request", idempotency_key="forget-1"
        ),
    )


@when("the space is exported with an item limit")
def export_with_limit(memory_world: dict[str, Any]) -> None:
    accepted = _run(
        memory_world,
        _services(memory_world).consolidation.export(
            _admin(memory_world), space_id=SPACE, max_items=10, idempotency_key="export-1"
        ),
    )
    memory_world["accepted"] = accepted
    memory_world["done"] = _run(
        memory_world,
        _services(memory_world).consolidation.run_once(
            CALLER_A, accepted.task.task_id, owner="bdd-worker"
        ),
    )


@when("the same command is retried with the same idempotency key and body")
def retry_same_command(memory_world: dict[str, Any]) -> None:
    admin = _admin(memory_world)
    services = _services(memory_world)
    command = EpisodeAppend(
        space_id=SPACE,
        actor_kind=ActorKind.USER,
        actor_ref="user-1",
        occurred_at=NOW,
        source_ref="chat://room/1#m2",
        sensitivity=Sensitivity.NORMAL,
        content="幂等写入",
    )
    memory_world["first"] = _run(
        memory_world, services.episodes.append(admin, command, idempotency_key="same-key")
    )
    memory_world["events_after_first"] = _run(memory_world, read_events(memory_world["postgres"]))
    memory_world["replay"] = _run(
        memory_world, services.episodes.append(admin, command, idempotency_key="same-key")
    )


@then("the episode is confirmed with its content digest")
def episode_confirmed(memory_world: dict[str, Any]) -> None:
    episode = memory_world["episode"]
    assert episode["content"] == EPISODE_CONTENT
    assert episode["content_digest"] == digest({"content": episode["content"]})


@then("reading the episode returns the same content with distinct occurred and observed times")
def episode_times_are_distinct(memory_world: dict[str, Any]) -> None:
    fetched = _run(
        memory_world,
        _services(memory_world).episodes.get(
            _admin(memory_world), memory_world["episode"]["episode_id"]
        ),
    )
    assert fetched == memory_world["episode"]
    assert fetched["occurred_at"] == OCCURRED
    assert fetched["observed_at"] == OBSERVED


@then("the episode append is recorded as a continuous outbox event in the same transaction")
def episode_event_is_continuous(memory_world: dict[str, Any]) -> None:
    events = [
        event
        for event in _run(memory_world, read_events(memory_world["postgres"]))
        if event["aggregate_id"] == SPACE
    ]
    assert [event["event_type"] for event in events] == SPACE_EVENT_TYPES
    assert [event["aggregate_seq"] for event in events] == [1, 2, 3]
    assert events[-1]["payload_hash"] == digest(events[-1]["payload"])
    assert events[-1]["payload"]["episode_id"] == memory_world["episode"]["episode_id"]


@then("the item is active at revision 1 with the actor's scope")
def item_is_active_revision_1(memory_world: dict[str, Any]) -> None:
    item = memory_world["item"]
    assert item["status"] == "active"
    assert item["revision"] == 1
    assert item["scope"] == {"user": None, "agent": None, "session": None}
    assert item["provenance"][0]["episode_id"] == memory_world["episode"]["episode_id"]


@then("a patch creates revision 2 while revision 1 remains immutable")
def patch_creates_revision_2(memory_world: dict[str, Any]) -> None:
    patched = _run(
        memory_world,
        _services(memory_world).items.patch(
            _admin(memory_world),
            memory_world["item_id"],
            ItemPatch(
                expected_revision=1,
                reason="manual update",
                content="来自对话的记忆（修订）",
            ),
            idempotency_key="patch-1",
        ),
    ).body
    assert patched["revision"] == REVISION_2
    revisions = _revisions(memory_world, memory_world["item_id"])
    assert [revision["content"] for revision in revisions] == ITEM_CONTENTS
    assert revisions[0]["state"] == "superseded"
    assert revisions[1]["state"] == "current"


@then("both changes are recorded as outbox events")
def both_changes_recorded(memory_world: dict[str, Any]) -> None:
    events = [
        event
        for event in _run(memory_world, read_events(memory_world["postgres"]))
        if event["aggregate_id"] == str(memory_world["item_id"])
    ]
    assert [event["event_type"] for event in events] == ITEM_EVENT_TYPES
    assert [event["aggregate_seq"] for event in events] == [1, 2]


@then("the patch is rejected as revision conflict")
def patch_rejected(memory_world: dict[str, Any]) -> None:
    conflict = memory_world["conflict"]
    assert conflict.code == "revision_conflict"
    assert conflict.status_code == HTTPStatus.CONFLICT
    assert dict(conflict.details) == CONFLICT_DETAILS


@then("a competing revision is retained as pending without changing the current revision")
def competing_revision_pending(memory_world: dict[str, Any]) -> None:
    services = _services(memory_world)
    detail = _run(memory_world, services.items.get(_admin(memory_world), memory_world["item_id"]))
    assert detail["revision"] == REVISION_2
    assert detail["content"] == "偏好英文回复"
    competing = _revisions(memory_world, memory_world["item_id"])[-1]
    assert competing["revision"] == REVISION_3
    assert competing["state"] == "competing"
    assert competing["content"] == "迟到的人工修改"


@then("an administrator can accept or reject the competing revision")
def admin_resolves_competing(memory_world: dict[str, Any]) -> None:
    services = _services(memory_world)
    admin = _admin(memory_world)
    rejected = _run(
        memory_world,
        services.items.resolve(
            admin,
            memory_world["item_id"],
            RevisionResolve(
                revision=REVISION_3,
                resolution=Resolution.REJECTED,
                expected_current_revision=REVISION_2,
                reason="reject late edit",
            ),
            idempotency_key="resolve-reject",
        ),
    ).body
    assert rejected["revision"] == REVISION_2
    assert rejected["content"] == "偏好英文回复"
    with pytest.raises(RevisionConflict):
        _run(
            memory_world,
            services.items.patch(
                admin,
                memory_world["item_id"],
                ItemPatch(
                    expected_revision=1,
                    reason="another late edit",
                    content="又一次迟到修改",
                ),
                idempotency_key="patch-stale-2",
            ),
        )
    accepted = _run(
        memory_world,
        services.items.resolve(
            admin,
            memory_world["item_id"],
            RevisionResolve(
                revision=REVISION_4,
                resolution=Resolution.ACCEPTED,
                expected_current_revision=REVISION_2,
                reason="accept late edit",
            ),
            idempotency_key="resolve-accept",
        ),
    ).body
    assert accepted["content"] == "又一次迟到修改"
    assert accepted["revision"] == REVISION_5


@then("only active, untombstoned items inside the verified scope are returned")
def only_visible_items_returned(memory_world: dict[str, Any]) -> None:
    page = memory_world["page"]
    returned = {UUID(item["item_id"]) for item in page["items"]}
    contents = [item["content"] for item in page["items"]]
    assert returned == memory_world["matching_ids"], contents
    assert not memory_world["excluded_ids"] & returned


@then("the scope, validity and tombstone filters are pushed down into the database query")
def filters_are_pushed_down(memory_world: dict[str, Any]) -> None:
    page = memory_world["page"]
    assert len(page["items"]) == TOP_K
    assert all(item["content"].startswith("needle alpha") for item in page["items"])
    with pytest.raises(ScopeViolation):
        _search(memory_world, memory_world["actor"], query="needle", user=USER_B)


@then("a filter that would widen the scope is rejected as scope violation")
def widening_is_rejected(memory_world: dict[str, Any]) -> None:
    session = {"issuer": ISSUER, "id": "session-user-a", "epoch": "9"}
    with pytest.raises(ScopeViolation):
        _search(memory_world, memory_world["actor"], session=session)


@then("valid time and observed time are reported separately")
def valid_and_observed_time(memory_world: dict[str, Any]) -> None:
    item = memory_world["page"]["items"][0]
    assert item["valid_from"] == "2026-12-04T12:00:00Z"
    assert item["observed_at"] == "2026-12-05T12:00:00Z"


@then("the result is indistinguishable from an absent resource")
def reads_are_indistinguishable(memory_world: dict[str, Any]) -> None:
    outcomes = memory_world["outcomes"]
    for name in ("episode", "item", "task"):
        assert outcomes[name] == outcomes[f"{name}_absent"], name
        assert outcomes[name] != "visible"
    assert outcomes["task"] == "none"
    assert outcomes["space_absent"] == "404:space_not_found"


@then("a search cache entry from one authorization context is never served to another")
def cache_is_not_shared(memory_world: dict[str, Any]) -> None:
    stack = _stack(memory_world)
    first = _search(memory_world, memory_world["actor"], query="needle")
    assert stack.cache.puts == 1
    assert len(first["items"]) == TOP_K
    other_caller = _search(memory_world, memory_world["caller_b"], query="needle")
    assert other_caller["items"] == []
    assert stack.cache.hits == 0
    assert stack.cache.puts == PUTS_AFTER_OTHER_CALLER
    re_credentialed = _run(
        memory_world, actor_principal(make_identity(), credential="sha256:" + "b" * 64)
    )
    _search(memory_world, re_credentialed, query="needle")
    assert stack.cache.hits == 0
    assert stack.cache.puts == PUTS_AFTER_RELOGIN


@then("every item is tombstoned with a forget revision before the task is acknowledged")
def items_tombstoned_before_ack(memory_world: dict[str, Any]) -> None:
    accepted = memory_world["accepted"]
    assert accepted.result.status_code == HTTPStatus.ACCEPTED
    assert accepted.task.status.value == "queued"
    services = _services(memory_world)
    for item_id in memory_world["item_ids"]:
        with pytest.raises(ItemNotFound):
            _run(memory_world, services.items.get(_admin(memory_world), item_id))
        revisions = _revisions(memory_world, item_id)
        assert revisions[-1]["change_type"] == "forget"
    space = _run(memory_world, services.spaces.get(_admin(memory_world), SPACE))
    assert space["status"] == "forgotten"
    assert space["revision"] == memory_world["revision_before"] + 1


@then("search and cache lookups immediately miss the forgotten items")
def search_and_cache_miss(memory_world: dict[str, Any]) -> None:
    stack = _stack(memory_world)
    assert _search(memory_world, _admin(memory_world))["items"] == []
    assert stack.cache.invalidations[-1] == (CALLER_A, SPACE)
    assert stack.cache.puts == PUTS_AFTER_FORGET


@then("the asynchronous task completes with no external cleanup pending")
def task_completes_without_cleanup(memory_world: dict[str, Any]) -> None:
    task_id = memory_world["accepted"].task.task_id
    done = _run(
        memory_world,
        _services(memory_world).consolidation.run_once(CALLER_A, task_id, owner="bdd-worker"),
    )
    assert done.status.value == "succeeded"
    assert done.external_cleanup == ExternalCleanup.NOT_REQUIRED


@then("forgetting the same space again returns the original task without new events")
def forget_again_is_idempotent(memory_world: dict[str, Any]) -> None:
    events_before = _run(memory_world, read_events(memory_world["postgres"]))
    again = _run(
        memory_world,
        _services(memory_world).consolidation.forget(
            _admin(memory_world), space_id=SPACE, reason="again", idempotency_key="forget-2"
        ),
    )
    assert again.task.task_id == memory_world["accepted"].task.task_id
    assert _run(memory_world, read_events(memory_world["postgres"])) == events_before


@then("an external provider that cannot confirm deletion leaves the task non-compliant")
def unconfirmed_cleanup_is_non_compliant(memory_world: dict[str, Any]) -> None:
    stack = _stack(memory_world)
    admin = _admin(memory_world)
    services = _services(memory_world)
    _run(
        memory_world,
        services.spaces.create(
            admin, space_id=OTHER_SPACE, retention_days=None, idempotency_key="space-2"
        ),
    )
    stack.external.outcomes.append(ExternalCleanup.UNCONFIRMED)
    accepted = _run(
        memory_world,
        services.consolidation.forget(
            admin, space_id=OTHER_SPACE, reason="cleanup", idempotency_key="forget-3"
        ),
    )
    done = _run(
        memory_world,
        services.consolidation.run_once(CALLER_A, accepted.task.task_id, owner="bdd-worker"),
    )
    assert done.external_cleanup == ExternalCleanup.UNCONFIRMED
    assert done.status.value == "succeeded"


@then("the export task produces an artifact with the current item, revision and provenance view")
def export_artifact_view(memory_world: dict[str, Any]) -> None:
    assert memory_world["done"].status.value == "succeeded"
    artifact = _run(
        memory_world,
        _services(memory_world).consolidation.export_artifact(
            _admin(memory_world), memory_world["accepted"].task.task_id
        ),
    )
    entry = artifact["items"][0]
    assert artifact["item_count"] == 1
    assert entry["item"]["content"] == "带来源的记忆（修订）"
    assert entry["item"]["provenance"][0]["source_kind"] == "episode"
    assert [revision["revision"] for revision in entry["revisions"]] == [1, 2]


@then("an export above the limit fails without a partial artifact")
def export_above_limit_fails(memory_world: dict[str, Any]) -> None:
    services = _services(memory_world)
    _run(
        memory_world,
        _create_item(memory_world, _admin(memory_world), key="item-2", content="第二条记忆"),
    )
    limited = _run(
        memory_world,
        services.consolidation.export(
            _admin(memory_world), space_id=SPACE, max_items=1, idempotency_key="export-limit"
        ),
    )
    done = _run(
        memory_world,
        services.consolidation.run_once(CALLER_A, limited.task.task_id, owner="bdd-worker"),
    )
    assert done.status.value == "failed"
    assert done.error_code == "export_limit_exceeded"
    with pytest.raises(ExportNotReady):
        _run(
            memory_world,
            services.consolidation.export_artifact(_admin(memory_world), limited.task.task_id),
        )


@then("the artifact is only readable inside the owning caller scope")
def artifact_is_caller_scoped(memory_world: dict[str, Any]) -> None:
    other = _run(memory_world, actor_principal(make_identity(ActorSpec(caller_id="caller-b"))))
    with pytest.raises(TaskNotFound):
        _run(
            memory_world,
            _services(memory_world).consolidation.export_artifact(
                other, memory_world["accepted"].task.task_id
            ),
        )


@then("the original response is replayed without a second write")
def replay_without_second_write(memory_world: dict[str, Any]) -> None:
    assert memory_world["replay"].replayed is True
    assert memory_world["replay"].body == memory_world["first"].body
    assert (
        _run(memory_world, read_events(memory_world["postgres"]))
        == memory_world["events_after_first"]
    )


@then("the same key with a different body is rejected as idempotency conflict")
def different_body_conflicts(memory_world: dict[str, Any]) -> None:
    with pytest.raises(IdempotencyConflict):
        _run(
            memory_world,
            _services(memory_world).episodes.append(
                _admin(memory_world),
                EpisodeAppend(
                    space_id=SPACE,
                    actor_kind=ActorKind.USER,
                    actor_ref="user-1",
                    occurred_at=NOW,
                    source_ref="chat://room/1#m3",
                    sensitivity=Sensitivity.NORMAL,
                    content="不同的正文",
                ),
                idempotency_key="same-key",
            ),
        )


async def _rollback_probe(postgres: MemoryPostgres, principal_digest: str) -> None:
    async def noop() -> CommandResult:
        return CommandResult(status_code=HTTPStatus.OK, body={"probe": True}, replayed=False)

    unit_of_work = PostgresMemoryUnitOfWork(postgres.app_factory)
    async with unit_of_work(CALLER_A) as tx:
        await execute_idempotent(
            tx,
            CALLER_A,
            command=IdempotentCommand(
                operation="rollback_probe",
                idempotency_key="rollback-key",
                request={"probe": True},
                principal_digest=principal_digest,
                space_id=SPACE,
            ),
            action=noop,
        )
        raise RuntimeError("rollback")


async def _idempotency_rows(postgres: MemoryPostgres) -> int:
    async with postgres.admin_engine.connect() as connection:
        value = await connection.scalar(
            text(
                "SELECT count(*) FROM memory.memory_idempotency "
                "WHERE idempotency_key = 'rollback-key'"
            )
        )
    return int(value or 0)


@then("a rolled back command leaves no idempotency record or event behind")
def rollback_leaves_nothing(memory_world: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="rollback"):
        _run(
            memory_world,
            _rollback_probe(memory_world["postgres"], _admin(memory_world).owner_digest),
        )
    assert _run(memory_world, _idempotency_rows(memory_world["postgres"])) == 0
    assert (
        _run(memory_world, read_events(memory_world["postgres"]))
        == memory_world["events_after_first"]
    )


@when("caller A requests memory capabilities")
def request_memory_capabilities(memory_world: dict[str, Any]) -> None:
    harness = build_api_harness(memory_world["postgres"])
    with harness.client as client:
        response = client.get(
            f"/api/v1/callers/{CALLER_A.caller_id}/memory/capabilities",
            headers=api_headers(),
        )
        memory_world["capabilities_status"] = response.status_code
        memory_world["capabilities_body"] = response.json()


@then("the capabilities response declares provider builtin-memory protocol 1.0.0")
def capabilities_declare_provider(memory_world: dict[str, Any]) -> None:
    assert memory_world["capabilities_status"] == HTTPStatus.OK
    body = memory_world["capabilities_body"]
    assert body["provider_id"] == "builtin-memory"
    assert body["protocol_version"] == "1.0.0"
    assert set(body) == {
        "provider_id",
        "protocol_version",
        "supports_vector_search",
        "supports_extraction",
        "supports_external_forget",
        "max_top_k",
    }


@then(
    "the capabilities response declares vector search, extraction and external forget unsupported"
)
def capabilities_declare_unsupported(memory_world: dict[str, Any]) -> None:
    body = memory_world["capabilities_body"]
    assert body["supports_vector_search"] is False
    assert body["supports_extraction"] is False
    assert body["supports_external_forget"] is False


@then("the capabilities response declares max top k 100")
def capabilities_declare_max_top_k(memory_world: dict[str, Any]) -> None:
    body = memory_world["capabilities_body"]
    assert body["max_top_k"] == CAPABILITIES_MAX_TOP_K
    assert type(body["max_top_k"]) is int


@given("a memory item with more than 200 revisions")
def item_with_more_than_200_revisions(memory_world: dict[str, Any]) -> None:
    space_owned_by_caller_a(memory_world)
    created = _run(
        memory_world,
        _create_item(memory_world, _admin(memory_world), key="item-1", content="分页记忆"),
    ).body
    item_id = _remember_item(memory_world, created)
    _run(
        memory_world,
        seed_revisions(memory_world["postgres"], CALLER_A, SPACE, item_id, total=PAGED_REVISIONS),
    )


@when("an administrator reads revisions following next_after_revision")
def read_revisions_following_keyset(memory_world: dict[str, Any]) -> None:
    item_id = memory_world["item_id"]
    harness = build_api_harness(memory_world["postgres"])
    pages: list[dict[str, Any]] = []
    with harness.client as client:
        query = ""
        for _ in range(4):
            response = client.get(
                f"/api/v1/callers/{CALLER_A.caller_id}/memory-items/{item_id}/revisions{query}",
                headers=api_headers(),
            )
            assert response.status_code == HTTPStatus.OK, response.text
            page = response.json()
            pages.append(page)
            cursor = page.get("next_after_revision")
            if cursor is None:
                break
            query = f"?after_revision={cursor}"
    memory_world["revision_pages"] = pages


@then("the pages contain 205 revisions once in ascending order")
def revision_pages_cover_history(memory_world: dict[str, Any]) -> None:
    pages = memory_world["revision_pages"]
    revisions = [revision["revision"] for page in pages for revision in page["revisions"]]
    assert revisions == list(range(1, PAGED_REVISIONS + 1))


@then("the first two pages have 100 revisions each")
def revision_pages_are_bounded(memory_world: dict[str, Any]) -> None:
    pages = memory_world["revision_pages"]
    assert [len(page["revisions"]) for page in pages] == [100, 100, 5]
    assert all(page["item_id"] == str(memory_world["item_id"]) for page in pages)


@then("the final page ends with a null next_after_revision")
def revision_pages_final_cursor(memory_world: dict[str, Any]) -> None:
    pages = memory_world["revision_pages"]
    assert [page["next_after_revision"] for page in pages] == [100, 200, None]
