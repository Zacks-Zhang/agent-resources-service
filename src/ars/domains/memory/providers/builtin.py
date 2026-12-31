"""builtin-memory：把 MemoryProviderSPI v1 委托给应用服务；抽取/整理不在 D05 范围。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING
from uuid import UUID

from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import ItemCreate, ItemPatch
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.application.services import MemoryServices
from ars.domains.memory.application.unit_of_work import AcceptedTask, CommandResult
from ars.domains.memory.domain.capabilities import BUILTIN_CAPABILITIES, ProviderCapabilities
from ars.domains.memory.domain.errors import InvalidRequest

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal

__all__ = ["BuiltinMemoryProvider", "CAPABILITIES"]

CAPABILITIES = BUILTIN_CAPABILITIES


class BuiltinMemoryProvider:
    def __init__(self, services: MemoryServices) -> None:
        self._services = services

    async def appendEpisode(
        self, principal: MemoryPrincipal, command: EpisodeAppend, *, idempotency_key: str
    ) -> CommandResult:
        return await self._services.episodes.append(
            principal, command, idempotency_key=idempotency_key
        )

    async def upsertItem(
        self,
        principal: MemoryPrincipal,
        *,
        item_id: UUID | None,
        command: ItemCreate | ItemPatch,
        idempotency_key: str,
    ) -> CommandResult:
        if item_id is None:
            if not isinstance(command, ItemCreate):
                raise InvalidRequest("creating an item requires an ItemCreate command")
            return await self._services.items.create(
                principal, command, idempotency_key=idempotency_key
            )
        if not isinstance(command, ItemPatch):
            raise InvalidRequest("updating an item requires an ItemPatch command")
        return await self._services.items.patch(
            principal, item_id, command, idempotency_key=idempotency_key
        )

    async def getItem(self, principal: MemoryPrincipal, item_id: UUID) -> Mapping[str, object]:
        return await self._services.items.get(principal, item_id)

    async def listRevisions(
        self,
        principal: MemoryPrincipal,
        item_id: UUID,
        *,
        after_revision: int = 0,
        page_size: int = 100,
    ) -> Mapping[str, object]:
        return await self._services.items.revisions(
            principal, item_id, after_revision=after_revision, page_size=page_size
        )

    async def search(
        self, principal: MemoryPrincipal, request: SearchRequest
    ) -> Mapping[str, object]:
        return await self._services.search.search(principal, request)

    async def consolidate(self, principal: MemoryPrincipal, *, space_id: str) -> int:
        """D05 不做抽取/整理/去重；capabilities.supports_extraction=false，调用即显式拒绝。"""

        raise InvalidRequest("builtin-memory does not support consolidation in this release")

    async def forget(
        self, principal: MemoryPrincipal, *, space_id: str, reason: str, idempotency_key: str
    ) -> AcceptedTask:
        return await self._services.consolidation.forget(
            principal, space_id=space_id, reason=reason, idempotency_key=idempotency_key
        )

    async def export(
        self,
        principal: MemoryPrincipal,
        *,
        space_id: str,
        max_items: int,
        idempotency_key: str,
    ) -> AcceptedTask:
        return await self._services.consolidation.export(
            principal, space_id=space_id, max_items=max_items, idempotency_key=idempotency_key
        )

    def capabilities(self) -> ProviderCapabilities:
        return CAPABILITIES
