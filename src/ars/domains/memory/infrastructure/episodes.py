"""Episode 仓储：同步追加与按 caller 读取。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.models import Episode
from ars.domains.memory.domain.scope import CallerScope

from ._rows import episode_from_row
from ._session import scope_parameters
from ._sql import EPISODE_BY_ID, INSERT_EPISODE


class PostgresEpisodeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, episode: Episode) -> None:
        await self._session.execute(text(INSERT_EPISODE), _parameters(episode))

    async def get(self, scope: CallerScope, episode_id: UUID) -> Episode | None:
        row = (
            (
                await self._session.execute(
                    text(EPISODE_BY_ID), scope_parameters(scope) | {"episode_id": episode_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else episode_from_row(row)


def _parameters(episode: Episode) -> dict[str, object]:
    return scope_parameters(episode.caller) | {
        "space_id": episode.space_id,
        "episode_id": episode.episode_id,
        "actor_kind": episode.actor_kind.value,
        "actor_ref": episode.actor_ref,
        "occurred_at": episode.occurred_at,
        "observed_at": episode.observed_at,
        "source_ref": episode.source_ref,
        "sensitivity": episode.sensitivity.value,
        "content": episode.content,
        "content_digest": episode.content_digest,
        "created_at": episode.created_at,
    }
