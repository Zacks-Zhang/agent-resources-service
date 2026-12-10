"""PostgreSQL 工作单元：同一 AsyncSession 绑定全部仓储，事务边界由 caller_transaction 决定。"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.model.domain.scope import CallerScope

from ._session import caller_transaction
from .events import PostgresEventOutbox
from .idempotency import PostgresIdempotencyStore
from .invocation_repository import PostgresInvocationRepository
from .registry_repository import PostgresRegistryRepository


@dataclass(slots=True)
class PostgresModelSession:
    session: AsyncSession
    scope: CallerScope
    registry: PostgresRegistryRepository = field(init=False)
    invocations: PostgresInvocationRepository = field(init=False)
    idempotency: PostgresIdempotencyStore = field(init=False)
    events: PostgresEventOutbox = field(init=False)

    def __post_init__(self) -> None:
        self.registry = PostgresRegistryRepository(self.session, self.scope)
        self.invocations = PostgresInvocationRepository(self.session, self.scope)
        self.idempotency = PostgresIdempotencyStore(self.session, self.scope)
        self.events = PostgresEventOutbox(self.session, self.scope)


class PostgresModelUnitOfWork:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[PostgresModelSession]:
        return self._open(scope)

    @asynccontextmanager
    async def _open(self, scope: CallerScope) -> AsyncGenerator[PostgresModelSession]:
        async with caller_transaction(self._factory, scope) as session:
            yield PostgresModelSession(session, scope)
