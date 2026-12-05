"""MemoryItem 应用服务：不可变 revision、competing 保留、解决与 tombstone 幂等。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from http import HTTPStatus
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
    MemoryStack,
    actor_principal,
    app_count,
    caller_only_principal,
    db,
    make_identity,
    query_scalar,
    read_events,
)

from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import (
    UNSET,
    ItemCreate,
    ItemPatch,
    ProvenanceSpec,
    RevisionResolve,
)
from ars.domains.memory.application.unit_of_work import CommandResult
from ars.domains.memory.domain import (
    ActorKind,
    ItemKind,
    ProvenanceKind,
    Resolution,
    Sensitivity,
)
from ars.domains.memory.domain.errors import (
    EpisodeNotFound,
    ItemNotFound,
    RevisionConflict,
    RevisionNotFound,
)
from ars.kernel.events.models import digest

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
CONTENT = "用户偏好用中文回复。"
PATCHED = "用户偏好用英文回复。"
COMPETING = "用户偏好用日文回复。"
REV_1 = 1
REV_2 = 2
REV_3 = 3
REV_4 = 4
UNKNOWN_REVISION = 99
ITEM_KEYS = {
    "item_id",
    "space_id",
    "kind",
    "content",
    "scope",
    "valid_from",
    "valid_until",
    "importance",
    "status",
    "revision",
    "observed_at",
    "created_at",
    "updated_at",
    "tombstoned_at",
    "provenance",
}
SCOPE_KEYS = {"user", "agent", "session"}
PROVENANCE_KEYS = {"provenance_id", "source_kind", "source_ref", "episode_id"}


def body_of(result: CommandResult) -> dict[str, Any]:
    return dict(result.body)


def revisions_of(result: Any) -> list[dict[str, Any]]:
    return list(result["revisions"])


async def _item_events(stack: MemoryStack, item_id: UUID) -> list[dict[str, Any]]:
    events = await read_events(db(stack))
    return [event for event in events if event["aggregate_id"] == str(item_id)]


@dataclass
class ItemScenario:
    """一个带 episode 的 space 与首个 item，减少各用例的样板代码。"""

    stack: MemoryStack
    principal: MemoryPrincipal
    episode_id: str
    created: dict[str, Any]

    @property
    def item_id(self) -> UUID:
        return UUID(str(self.created["item_id"]))

    async def patch(self, *, expected_revision: int, key: str, **changes: Any) -> CommandResult:
        fields: dict[str, Any] = {"content": PATCHED, **changes}
        return await self.stack.services.items.patch(
            self.principal,
            self.item_id,
            ItemPatch(expected_revision=expected_revision, reason="manual correction", **fields),
            idempotency_key=key,
        )

    async def revisions(self) -> list[dict[str, Any]]:
        return revisions_of(await self.stack.services.items.revisions(self.principal, self.item_id))

    async def item(self) -> Any:
        return await self.stack.services.items.get(self.principal, self.item_id)

    async def resolve(
        self, revision: int, *, resolution: Resolution, expected_current_revision: int, key: str
    ) -> CommandResult:
        return await self.stack.services.items.resolve(
            self.principal,
            self.item_id,
            RevisionResolve(
                revision=revision,
                resolution=resolution,
                expected_current_revision=expected_current_revision,
                reason="manual resolution",
            ),
            idempotency_key=key,
        )

    async def conflict(self) -> None:
        await self.patch(expected_revision=REV_1, key="patch-1")
        with pytest.raises(RevisionConflict):
            await self.patch(expected_revision=REV_1, key="patch-2", content=COMPETING)


async def _scenario(stack: MemoryStack, *, identity: ActorIdentity | None = None) -> ItemScenario:
    principal = await actor_principal(identity) if identity else await caller_only_principal()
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
            occurred_at=NOW - timedelta(days=1),
            source_ref="chat://room/1#m1",
            sensitivity=Sensitivity.NORMAL,
            content="原始对话记录",
        ),
        idempotency_key="episode-1",
    )
    episode_id = str(episode.body["episode_id"])
    created = body_of(
        await services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content=CONTENT,
                valid_from=NOW - timedelta(days=1),
                valid_until=NOW + timedelta(days=365),
                importance=50,
                provenance=(
                    ProvenanceSpec(
                        source_kind=ProvenanceKind.EPISODE,
                        source_ref="chat://room/1#m1",
                        episode_id=UUID(episode_id),
                    ),
                ),
            ),
            idempotency_key="item-1",
        )
    )
    return ItemScenario(stack, principal, episode_id, created)


async def test_create_item_is_active_revision_1_with_actor_scope(stack: MemoryStack) -> None:
    scenario = await _scenario(stack, identity=make_identity())
    view = scenario.created
    assert set(view) == ITEM_KEYS
    assert view["space_id"] == SPACE
    assert view["kind"] == "semantic"
    assert view["content"] == CONTENT
    assert view["status"] == "active"
    assert view["revision"] == REV_1
    assert view["tombstoned_at"] is None
    assert view["observed_at"] == "2026-12-05T12:00:00Z"
    assert view["valid_from"] == "2026-12-04T12:00:00Z"
    assert view["valid_until"] == "2027-12-05T12:00:00Z"
    assert set(view["scope"]) == SCOPE_KEYS
    assert view["scope"]["user"] == {"issuer": IDP, "subject": "user-a"}
    assert view["scope"]["agent"] == {"issuer": ISSUER, "id": "agent-user-a"}
    assert view["scope"]["session"] == {"issuer": ISSUER, "id": "session-user-a", "epoch": "7"}
    provenance = view["provenance"]
    assert len(provenance) == 1
    assert set(provenance[0]) == PROVENANCE_KEYS
    assert provenance[0]["episode_id"] == scenario.episode_id
    assert provenance[0]["source_kind"] == "episode"
    detail = await scenario.item()
    assert detail["content"] == CONTENT
    assert detail["provenance"][0]["episode_id"] == scenario.episode_id
    created = (await _item_events(stack, UUID(str(view["item_id"]))))[-1]
    assert created["event_type"] == "memory.item.created"
    assert created["aggregate_id"] == view["item_id"]
    assert created["aggregate_seq"] == REV_1
    assert created["payload_hash"] == digest(created["payload"])
    assert "content" not in created["payload"]
    assert "content_digest" not in created["payload"]
    assert CONTENT not in str(created["payload"])


async def test_provenance_must_point_at_episode_in_same_space(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    services = stack.services
    for space_id in (SPACE, "space-2"):
        await services.spaces.create(
            principal, space_id=space_id, retention_days=None, idempotency_key=space_id
        )
    foreign = await services.episodes.append(
        principal,
        EpisodeAppend(
            space_id="space-2",
            actor_kind=ActorKind.USER,
            actor_ref="user-1",
            occurred_at=NOW,
            source_ref="chat://room/2#m1",
            sensitivity=Sensitivity.NORMAL,
            content="另一个空间的记录",
        ),
        idempotency_key="episode-2",
    )
    for index, episode_id in enumerate((str(UUID(int=0)), foreign.body["episode_id"])):
        with pytest.raises(EpisodeNotFound):
            await services.items.create(
                principal,
                ItemCreate(
                    space_id=SPACE,
                    kind=ItemKind.SEMANTIC,
                    content=CONTENT,
                    valid_from=NOW,
                    valid_until=None,
                    importance=50,
                    provenance=(
                        ProvenanceSpec(
                            source_kind=ProvenanceKind.EPISODE,
                            source_ref="chat://room/1#m1",
                            episode_id=UUID(str(episode_id)),
                        ),
                    ),
                ),
                idempotency_key=f"item-{index}",
            )
    assert await app_count(db(stack), "memory_items", CALLER_A) == 0


async def test_patch_creates_revision_2_and_keeps_revision_1_immutable(
    stack: MemoryStack,
) -> None:
    scenario = await _scenario(stack)
    view = body_of(await scenario.patch(expected_revision=REV_1, key="patch-1"))
    assert view["revision"] == REV_2
    assert view["content"] == PATCHED
    assert view["status"] == "active"
    revisions = await scenario.revisions()
    assert [revision["revision"] for revision in revisions] == [REV_1, REV_2]
    assert revisions[0]["state"] == "superseded"
    assert revisions[0]["content"] == CONTENT
    assert revisions[0]["change_type"] == "create"
    assert revisions[1]["state"] == "current"
    assert revisions[1]["change_type"] == "update"
    assert revisions[1]["parent_revision"] == REV_1
    assert revisions[1]["content"] == PATCHED
    assert revisions[1]["actor_ref"] == "CALLER_ONLY:caller-a"
    events = await _item_events(stack, scenario.item_id)
    assert [event["event_type"] for event in events] == [
        "memory.item.created",
        "memory.item.updated",
    ]
    assert [event["aggregate_seq"] for event in events] == [REV_1, REV_2]


async def test_patch_explicit_null_clears_valid_until(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    view = body_of(
        await scenario.patch(
            expected_revision=REV_1, key="patch-1", content=UNSET, valid_until=None
        )
    )
    assert view["content"] == CONTENT
    assert view["valid_until"] is None
    assert view["revision"] == REV_2


async def test_patch_to_past_validity_invalidates_item(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    view = body_of(
        await scenario.patch(
            expected_revision=REV_1,
            key="patch-1",
            content=UNSET,
            valid_until=NOW - timedelta(seconds=1),
        )
    )
    assert view["status"] == "invalidated"
    assert (await scenario.revisions())[-1]["change_type"] == "invalidate"


async def test_stale_patch_keeps_competing_revision_pending(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    await scenario.conflict()
    current = await scenario.item()
    assert current["revision"] == REV_2
    assert current["content"] == PATCHED
    revisions = await scenario.revisions()
    competing = revisions[REV_3 - 1]
    assert competing["revision"] == REV_3
    assert competing["state"] == "competing"
    assert competing["resolution"] == "pending"
    assert competing["parent_revision"] == REV_1
    assert competing["change_type"] == "conflict"
    assert competing["content"] == COMPETING
    events = await _item_events(stack, scenario.item_id)
    assert events[-1]["event_type"] == "memory.item.conflicted"
    assert events[-1]["aggregate_seq"] == REV_3
    assert len(revisions) == REV_3


async def test_stale_patch_reports_current_and_competing_revisions(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    await scenario.patch(expected_revision=REV_1, key="patch-1")
    with pytest.raises(RevisionConflict) as caught:
        await scenario.patch(expected_revision=REV_1, key="patch-2", content=COMPETING)
    assert dict(caught.value.details) == {"current_revision": REV_2, "competing_revision": REV_3}
    assert caught.value.status_code == HTTPStatus.CONFLICT
    assert caught.value.code == "revision_conflict"


async def test_resolve_rejected_keeps_item_unchanged(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    await scenario.conflict()
    view = body_of(
        await scenario.resolve(
            REV_3, resolution=Resolution.REJECTED, expected_current_revision=REV_2, key="resolve-1"
        )
    )
    assert view["content"] == PATCHED
    assert view["revision"] == REV_2
    competing = (await scenario.revisions())[REV_3 - 1]
    assert competing["resolution"] == "rejected"
    with pytest.raises(RevisionNotFound):
        await scenario.resolve(
            REV_3, resolution=Resolution.ACCEPTED, expected_current_revision=REV_2, key="resolve-2"
        )
    events = await _item_events(stack, scenario.item_id)
    assert events[-1]["event_type"] == "memory.item.revision_resolved"


async def test_stale_patch_replay_then_valid_patch_uses_max_plus_one(
    stack: MemoryStack,
) -> None:
    """当前 revision 2：过期 PATCH→409+competing 3；同键重放不新增；expected=2→revision 4。"""

    scenario = await _scenario(stack)
    await scenario.patch(expected_revision=REV_1, key="patch-1")
    with pytest.raises(RevisionConflict) as first:
        await scenario.patch(expected_revision=REV_1, key="stale-key", content=COMPETING)
    assert dict(first.value.details) == {"current_revision": REV_2, "competing_revision": REV_3}
    with pytest.raises(RevisionConflict) as replay:
        await scenario.patch(expected_revision=REV_1, key="stale-key", content=COMPETING)
    assert dict(replay.value.details) == dict(first.value.details)
    competing = await query_scalar(
        db(stack),
        "SELECT count(*) FROM memory.memory_revisions WHERE state = 'competing'",
    )
    assert competing == 1
    valid = body_of(await scenario.patch(expected_revision=REV_2, key="patch-valid"))
    assert valid["revision"] == REV_4
    assert valid["content"] == PATCHED
    revisions = await scenario.revisions()
    assert [(revision["revision"], revision["state"]) for revision in revisions] == [
        (REV_1, "superseded"),
        (REV_2, "superseded"),
        (REV_3, "competing"),
        (REV_4, "current"),
    ]
    assert revisions[REV_3 - 1]["content"] == COMPETING


async def test_replayed_stale_patch_keeps_single_competing_row(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    await scenario.patch(expected_revision=REV_1, key="patch-1")
    for _ in range(2):
        with pytest.raises(RevisionConflict):
            await scenario.patch(expected_revision=REV_1, key="same-key", content=COMPETING)
    competing = await query_scalar(
        db(stack),
        "SELECT count(*) FROM memory.memory_revisions WHERE state = 'competing'",
    )
    assert competing == 1


async def test_resolve_accepted_promotes_competing_content(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    await scenario.conflict()
    view = body_of(
        await scenario.resolve(
            REV_3, resolution=Resolution.ACCEPTED, expected_current_revision=REV_2, key="resolve-1"
        )
    )
    assert view["revision"] == REV_4
    assert view["content"] == COMPETING
    revisions = await scenario.revisions()
    assert [(revision["revision"], revision["state"]) for revision in revisions] == [
        (REV_1, "superseded"),
        (REV_2, "superseded"),
        (REV_3, "competing"),
        (REV_4, "current"),
    ]
    assert revisions[REV_3 - 1]["resolution"] == "accepted"
    assert revisions[REV_4 - 1]["change_type"] == "resolve"
    assert revisions[REV_4 - 1]["parent_revision"] == REV_2
    assert revisions[REV_4 - 1]["content"] == COMPETING


async def test_resolve_accepted_with_stale_current_revision_is_conflict(
    stack: MemoryStack,
) -> None:
    scenario = await _scenario(stack)
    await scenario.conflict()
    with pytest.raises(RevisionConflict) as caught:
        await scenario.resolve(
            REV_3, resolution=Resolution.ACCEPTED, expected_current_revision=REV_1, key="resolve-1"
        )
    assert dict(caught.value.details) == {"current_revision": REV_2}
    with pytest.raises(RevisionNotFound):
        await scenario.resolve(
            UNKNOWN_REVISION,
            resolution=Resolution.ACCEPTED,
            expected_current_revision=REV_2,
            key="resolve-2",
        )


async def test_delete_tombstones_and_is_idempotent(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    view = body_of(
        await stack.services.items.delete(
            scenario.principal, scenario.item_id, reason="user request", idempotency_key="delete-1"
        )
    )
    assert view["status"] == "forgotten"
    assert view["tombstoned_at"] == "2026-12-05T12:00:00Z"
    assert view["revision"] == REV_2
    revisions = await scenario.revisions()
    assert revisions[-1]["change_type"] == "forget"
    assert revisions[-1]["state"] == "current"
    assert revisions[-1]["item_status"] == "forgotten"
    assert revisions[-1]["reason"] == "user request"
    with pytest.raises(ItemNotFound):
        await scenario.item()
    events_before = await read_events(db(stack))
    again = body_of(
        await stack.services.items.delete(
            scenario.principal,
            scenario.item_id,
            reason="user request again",
            idempotency_key="delete-2",
        )
    )
    assert again == view
    assert len(await read_events(db(stack))) == len(events_before)
    assert len(await scenario.revisions()) == len(revisions)
    with pytest.raises(ItemNotFound):
        await scenario.patch(expected_revision=REV_2, key="patch-after-delete")


async def test_item_reads_hide_other_callers(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    other = await caller_only_principal(caller=CALLER_B)
    assert other.caller == CALLER_B
    with pytest.raises(ItemNotFound):
        await stack.services.items.get(other, scenario.item_id)
    with pytest.raises(ItemNotFound):
        await stack.services.items.revisions(other, scenario.item_id)


async def test_document_provenance_skips_episode_verification(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    created = body_of(
        await stack.services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content="来自文档的记忆",
                valid_from=NOW,
                valid_until=None,
                importance=1,
                provenance=(
                    ProvenanceSpec(source_kind=ProvenanceKind.DOCUMENT, source_ref="doc://1"),
                ),
            ),
            idempotency_key="item-doc",
        )
    )
    provenance = cast(list[dict[str, Any]], created["provenance"])
    assert provenance[0]["source_kind"] == "document"
    assert provenance[0]["episode_id"] is None


async def test_delete_same_key_replays_without_new_revision_or_event(stack: MemoryStack) -> None:
    scenario = await _scenario(stack)
    events_before = len(await read_events(db(stack)))
    first = body_of(
        await stack.services.items.delete(
            scenario.principal, scenario.item_id, reason="gone", idempotency_key="delete-1"
        )
    )
    assert len(await read_events(db(stack))) == events_before + 1
    replay = await stack.services.items.delete(
        scenario.principal, scenario.item_id, reason="gone", idempotency_key="delete-1"
    )
    assert replay.replayed is True
    assert body_of(replay) == first
    assert len(await read_events(db(stack))) == events_before + 1
    assert [revision["revision"] for revision in await scenario.revisions()] == [REV_1, REV_2]


async def test_resolve_accepted_same_key_replays_without_new_revision_or_event(
    stack: MemoryStack,
) -> None:
    scenario = await _scenario(stack)
    await scenario.conflict()
    first = await scenario.resolve(
        REV_3, resolution=Resolution.ACCEPTED, expected_current_revision=REV_2, key="resolve-1"
    )
    assert first.replayed is False
    events_before = len(await read_events(db(stack)))
    replay = await scenario.resolve(
        REV_3, resolution=Resolution.ACCEPTED, expected_current_revision=REV_2, key="resolve-1"
    )
    assert replay.replayed is True
    assert dict(replay.body) == dict(first.body)
    assert len(await read_events(db(stack))) == events_before
    assert [revision["revision"] for revision in await scenario.revisions()] == [
        REV_1,
        REV_2,
        REV_3,
        REV_4,
    ]
