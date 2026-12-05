"""按 scope 收窄的全文检索：缓存键含 authz_context_hash、完整 memory scope 与 space_revision。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from ars.domains.memory.application.access import MEMORY_SCOPE, require_scopes
from ars.domains.memory.application.unit_of_work import MemoryUnitOfWork
from ars.domains.memory.application.views import search_page_view
from ars.domains.memory.domain.enums import ItemKind, SpaceStatus
from ars.domains.memory.domain.errors import InvalidRequest, SpaceNotFound
from ars.domains.memory.domain.models import SearchPage, SearchQuery
from ars.domains.memory.domain.ports import Clock, SearchCache
from ars.domains.memory.domain.scope import MemoryScope, MemoryScopeRef, NarrowedScope
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal


@dataclass(frozen=True, slots=True)
class SearchRequest:
    """检索输入：user/agent/session 过滤只能收窄已验证 actor，不能扩展。"""

    space_id: str
    as_of: datetime | None
    valid_only: bool
    top_k: int
    query: str | None
    kind: ItemKind | None
    user: Mapping[str, str] | None
    agent: Mapping[str, str] | None
    session: Mapping[str, str] | None

    def to_query(self) -> SearchQuery:
        try:
            return SearchQuery(
                self.space_id,
                as_of=self.as_of,
                valid_only=self.valid_only,
                top_k=self.top_k,
                query=self.query,
                kind=self.kind,
            )
        except ValueError as error:
            raise InvalidRequest(str(error)) from None


def cache_key(
    principal: MemoryPrincipal,
    narrowed: NarrowedScope,
    *,
    space_revision: int,
    query: SearchQuery,
) -> str:
    """同一授权上下文、完整 scope（含过滤）与空间版本才允许共享缓存项。"""

    return digest(
        {
            "authz_context_hash": principal.authz_context_hash,
            "scope": narrowed.cache_identity(),
            "space_revision": space_revision,
            "query": query.cache_identity(),
        }
    )


class SearchService:
    def __init__(self, *, uow: MemoryUnitOfWork, clock: Clock, cache: SearchCache) -> None:
        self._uow = uow
        self._clock = clock
        self._cache = cache

    async def search(self, principal: MemoryPrincipal, request: SearchRequest) -> dict[str, object]:
        require_scopes(principal, MEMORY_SCOPE)
        scope = MemoryScope(
            principal.caller,
            request.space_id,
            MemoryScopeRef.from_actor(principal.actor),
        )
        narrowed = scope.narrow(user=request.user, agent=request.agent, session=request.session)
        query = request.to_query()
        async with self._uow(principal.caller) as tx:
            space = await tx.spaces.get(principal.caller, request.space_id)
            space_revision = await tx.search.space_revision_for_share(
                principal.caller, request.space_id
            )
            if space is None or space_revision is None:
                raise SpaceNotFound()
            if space.status is SpaceStatus.FORGOTTEN:
                return search_page_view(request.space_id, space_revision, ())
            key = cache_key(principal, narrowed, space_revision=space_revision, query=query)
            cached = self._cache.get(key)
            if cached is not None:
                return search_page_view(cached.space_id, cached.space_revision, cached.items)
            page = SearchPage(
                request.space_id,
                space_revision,
                await tx.search.search(narrowed, query, now=self._clock.now()),
            )
            self._cache.put(key, page)
            return search_page_view(request.space_id, space_revision, page.items)
