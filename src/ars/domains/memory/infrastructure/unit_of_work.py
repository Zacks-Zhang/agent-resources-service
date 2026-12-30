"""PostgreSQL 工作单元：同一 AsyncSession 绑定全部仓储，事务边界由 caller_transaction 决定。"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.memory.domain.scope import CallerScope

from ._session import caller_transaction
from .episodes import PostgresEpisodeRepository
from .events import PostgresEventOutbox
from .exports import PostgresExportRepository
from .idempotency import PostgresIdempotencyStore
from .items import PostgresItemRepository
from .revisions import PostgresRevisionRepository
from .search import PostgresSearchRepository
from .spaces import PostgresSpaceRepository
from .task_authorizations import AuthorizedTaskRepository, PostgresTaskAuthorizationRepository
from .tasks import PostgresTaskRepository


@dataclass(slots=True)
class PostgresMemorySession:
    session: AsyncSession
    spaces: PostgresSpaceRepository = field(init=False)
    episodes: PostgresEpisodeRepository = field(init=False)
    items: PostgresItemRepository = field(init=False)
    revisions: PostgresRevisionRepository = field(init=False)
    search: PostgresSearchRepository = field(init=False)
    tasks: PostgresTaskRepository = field(init=False)
    task_authorizations: PostgresTaskAuthorizationRepository = field(init=False)
    exports: PostgresExportRepository = field(init=False)
    events: PostgresEventOutbox = field(init=False)
    idempotency: PostgresIdempotencyStore = field(init=False)

    def __post_init__(self) -> None:
        self.spaces = PostgresSpaceRepository(self.session)
        self.episodes = PostgresEpisodeRepository(self.session)
        self.items = PostgresItemRepository(self.session)
        self.revisions = PostgresRevisionRepository(self.session)
        self.search = PostgresSearchRepository(self.session)
        authorizations = PostgresTaskAuthorizationRepository(self.session)
        self.tasks = AuthorizedTaskRepository(self.session, authorizations)
        self.task_authorizations = authorizations
        self.exports = PostgresExportRepository(self.session)
        self.events = PostgresEventOutbox(self.session)
        self.idempotency = PostgresIdempotencyStore(self.session)


class PostgresMemoryUnitOfWork:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[PostgresMemorySession]:
        return self._open(scope)

    @asynccontextmanager
    async def _open(self, scope: CallerScope) -> AsyncGenerator[PostgresMemorySession]:
        async with caller_transaction(self._factory, scope) as session:
            yield PostgresMemorySession(session)
