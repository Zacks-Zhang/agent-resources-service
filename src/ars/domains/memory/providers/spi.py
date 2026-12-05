"""MemoryProviderSPI v1：默认与外部 provider 共同实现的类型化协议（方法名按 SPI 冻结）。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, runtime_checkable
from uuid import UUID

from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import ItemCreate, ItemPatch
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.application.unit_of_work import AcceptedTask, CommandResult
from ars.domains.memory.domain.enums import ExternalCleanup
from ars.domains.memory.domain.scope import CallerScope

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal

__all__ = ["MemoryProviderSPI", "ProviderCapabilities"]


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    provider_id: str
    protocol_version: str
    supports_vector_search: bool
    supports_extraction: bool
    supports_external_forget: bool
    max_top_k: int


@runtime_checkable
class MemoryProviderSPI(Protocol):
    """upsertItem：item_id 为空即创建（ItemCreate），否则按 expected_revision 更新（ItemPatch）。"""

    async def appendEpisode(
        self, principal: MemoryPrincipal, command: EpisodeAppend, *, idempotency_key: str
    ) -> CommandResult: ...

    async def upsertItem(
        self,
        principal: MemoryPrincipal,
        *,
        item_id: UUID | None,
        command: ItemCreate | ItemPatch,
        idempotency_key: str,
    ) -> CommandResult: ...

    async def getItem(self, principal: MemoryPrincipal, item_id: UUID) -> Mapping[str, object]: ...

    async def listRevisions(
        self, principal: MemoryPrincipal, item_id: UUID
    ) -> Mapping[str, object]: ...

    async def search(
        self, principal: MemoryPrincipal, request: SearchRequest
    ) -> Mapping[str, object]: ...

    async def consolidate(self, principal: MemoryPrincipal, *, space_id: str) -> int: ...

    async def forget(
        self, principal: MemoryPrincipal, *, space_id: str, reason: str, idempotency_key: str
    ) -> AcceptedTask: ...

    async def export(
        self,
        principal: MemoryPrincipal,
        *,
        space_id: str,
        max_items: int,
        idempotency_key: str,
    ) -> AcceptedTask: ...

    def capabilities(self) -> ProviderCapabilities: ...


@runtime_checkable
class ExternalCleanupSPI(Protocol):
    """外部清理端口（与 domain ExternalCleanupPort 同形）；默认实现返回 not_required。"""

    async def forget(
        self, scope: CallerScope, *, space_id: str, item_ids: Sequence[UUID]
    ) -> ExternalCleanup: ...
