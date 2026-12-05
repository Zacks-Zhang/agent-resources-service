"""Episode 用例：同步追加原始事件并读回；observed time 取服务端时钟。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from ars.domains.memory.application.access import MEMORY_SCOPE, require_scopes
from ars.domains.memory.application.unit_of_work import (
    CommandResult,
    IdempotentCommand,
    MemorySession,
    MemoryUnitOfWork,
    execute_idempotent,
)
from ars.domains.memory.application.views import episode_view, timestamp
from ars.domains.memory.domain.enums import ActorKind, Sensitivity, SpaceStatus
from ars.domains.memory.domain.errors import EpisodeNotFound, SpaceNotActive, SpaceNotFound
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import Episode
from ars.domains.memory.domain.ports import Clock
from ars.domains.memory.domain.scope import CallerScope
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal


@dataclass(frozen=True, slots=True)
class EpisodeAppend:
    """追加 episode 的全部输入；请求体不含 scope，scope 只来自已验证 actor。"""

    space_id: str
    actor_kind: ActorKind
    actor_ref: str
    occurred_at: datetime
    source_ref: str
    sensitivity: Sensitivity
    content: str

    def request_mapping(self) -> dict[str, object]:
        return {
            "space_id": self.space_id,
            "actor_kind": self.actor_kind.value,
            "actor_ref": self.actor_ref,
            "occurred_at": timestamp(self.occurred_at),
            "source_ref": self.source_ref,
            "sensitivity": self.sensitivity.value,
            "content": self.content,
        }


class EpisodeService:
    def __init__(self, *, uow: MemoryUnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def append(
        self, principal: MemoryPrincipal, command: EpisodeAppend, *, idempotency_key: str
    ) -> CommandResult:
        require_scopes(principal, MEMORY_SCOPE)
        async with self._uow(principal.caller) as tx:
            return await execute_idempotent(
                tx,
                principal.caller,
                command=IdempotentCommand(
                    operation="episode.append",
                    idempotency_key=idempotency_key,
                    request=command.request_mapping(),
                    principal_digest=principal.owner_digest,
                    space_id=command.space_id,
                ),
                action=lambda: self._append(tx, principal.caller, command),
            )

    async def _append(
        self, tx: MemorySession, scope: CallerScope, command: EpisodeAppend
    ) -> CommandResult:
        space = await tx.spaces.get_for_update(scope, command.space_id)
        if space is None:
            raise SpaceNotFound()
        if space.status is not SpaceStatus.ACTIVE:
            raise SpaceNotActive()
        now = self._clock.now()
        episode_id = uuid4()
        episode = Episode(
            caller=scope,
            space_id=command.space_id,
            episode_id=episode_id,
            actor_kind=command.actor_kind,
            actor_ref=command.actor_ref,
            occurred_at=command.occurred_at,
            observed_at=now,
            source_ref=command.source_ref,
            sensitivity=command.sensitivity,
            content=command.content,
            content_digest=digest({"content": command.content}),
            created_at=now,
        )
        await tx.episodes.insert(episode)
        await tx.events.append(
            memory_event(
                scope,
                command.space_id,
                "memory.episode.appended",
                {
                    "episode_id": str(episode_id),
                    "space_id": command.space_id,
                    "sensitivity": command.sensitivity.value,
                },
                occurred_at=now,
            )
        )
        return CommandResult(status_code=201, body=episode_view(episode), replayed=False)

    async def get(self, principal: MemoryPrincipal, episode_id: UUID) -> dict[str, object]:
        require_scopes(principal, MEMORY_SCOPE)
        async with self._uow(principal.caller) as tx:
            episode = await tx.episodes.get(principal.caller, episode_id)
            space = (
                await tx.spaces.get(principal.caller, episode.space_id)
                if episode is not None
                else None
            )
        if episode is None or space is None or space.status is not SpaceStatus.ACTIVE:
            raise EpisodeNotFound()
        return episode_view(episode)
