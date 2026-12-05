"""Episode 应用服务：同步落库、occurred/observed 分离、事件与空间状态约束。"""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from uuid import UUID

import pytest
from memory.manual.support import CALLER_B, NOW, MemoryStack, caller_only_principal, db, read_events

from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.domain import ActorKind, Sensitivity
from ars.domains.memory.domain.errors import EpisodeNotFound, SpaceNotActive, SpaceNotFound
from ars.kernel.events.models import digest

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
EPISODE_SEQ = 2
OCCURRED = "2026-11-25T12:00:00Z"
OBSERVED = "2026-12-05T12:00:00Z"
ABSENT_EPISODE = UUID(int=0)
EPISODE_KEYS = {
    "episode_id",
    "space_id",
    "actor",
    "occurred_at",
    "observed_at",
    "source_ref",
    "sensitivity",
    "content",
    "content_digest",
}
CONTENT = "用户偏好每周一早上汇总待办事项。"


def episode_command(*, key_content: str = CONTENT) -> EpisodeAppend:
    return EpisodeAppend(
        space_id=SPACE,
        actor_kind=ActorKind.USER,
        actor_ref="user-1",
        occurred_at=NOW - timedelta(days=10),
        source_ref="chat://room/1#m1",
        sensitivity=Sensitivity.NORMAL,
        content=key_content,
    )


async def _append(stack: MemoryStack, admin, *, key: str = "episode-1") -> dict:
    result = await stack.services.episodes.append(admin, episode_command(), idempotency_key=key)
    return dict(result.body)


async def _space(stack: MemoryStack, admin) -> None:
    await stack.services.spaces.create(
        admin, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )


async def test_append_episode_separates_occurred_and_observed(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    await _space(stack, admin)
    result = await stack.services.episodes.append(
        admin, episode_command(), idempotency_key="episode-1"
    )
    assert result.status_code == HTTPStatus.CREATED
    assert result.replayed is False
    view = dict(result.body)
    assert set(view) == EPISODE_KEYS
    assert view["space_id"] == SPACE
    assert view["actor"] == {"kind": "user", "ref": "user-1"}
    assert view["occurred_at"] == OCCURRED
    assert view["observed_at"] == OBSERVED
    assert view["occurred_at"] != view["observed_at"]
    assert view["content"] == CONTENT
    assert view["content_digest"] == digest({"content": CONTENT})
    assert view["sensitivity"] == "normal"
    assert await stack.services.episodes.get(admin, UUID(str(view["episode_id"]))) == view


async def test_episode_append_event_has_no_content(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    await _space(stack, admin)
    view = await _append(stack, admin)
    events = await read_events(db(stack))
    appended = events[-1]
    assert appended["event_type"] == "memory.episode.appended"
    assert appended["aggregate_id"] == SPACE
    assert appended["aggregate_seq"] == EPISODE_SEQ
    assert appended["payload"]["episode_id"] == view["episode_id"]
    assert appended["payload_hash"] == digest(appended["payload"])
    assert "content" not in appended["payload"]
    assert "content_digest" not in appended["payload"]
    assert CONTENT not in str(appended["payload"])


async def test_episode_requires_visible_active_space(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    with pytest.raises(SpaceNotFound):
        await _append(stack, admin)
    await _space(stack, admin)
    await stack.services.consolidation.forget(
        admin, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(SpaceNotActive):
        await _append(stack, admin, key="episode-2")


async def test_episode_is_invisible_across_callers_and_when_absent(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    await _space(stack, admin)
    view = await _append(stack, admin)
    other = await caller_only_principal(caller=CALLER_B)
    with pytest.raises(EpisodeNotFound):
        await stack.services.episodes.get(other, view["episode_id"])
    with pytest.raises(EpisodeNotFound):
        await stack.services.episodes.get(admin, ABSENT_EPISODE)


async def test_episode_replay_returns_same_episode_without_new_event(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    await _space(stack, admin)
    first = await _append(stack, admin)
    replay = await _append(stack, admin)
    assert replay == first
    events = await read_events(db(stack))
    assert [event["event_type"] for event in events] == [
        "memory.space.created",
        "memory.episode.appended",
    ]


async def test_forgotten_space_hides_episodes(stack: MemoryStack) -> None:
    admin = await caller_only_principal()
    await _space(stack, admin)
    view = await _append(stack, admin)
    await stack.services.consolidation.forget(
        admin, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    with pytest.raises(EpisodeNotFound):
        await stack.services.episodes.get(admin, UUID(str(view["episode_id"])))
