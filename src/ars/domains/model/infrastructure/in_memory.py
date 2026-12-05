"""模型域进程内工作单元：仅作单元测试 fixture，与 PostgreSQL 实现共享同一契约测试。

会话内的写入先进入待提交层，退出时原子应用到共享状态或整体丢弃；同一 UoW 的
事务按 advisory lock 与 alias 行锁的语义串行化，提交时的唯一冲突抛 IntegrityError。
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Iterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import Clock
from ars.kernel.events.models import EventDraft

from ._memory import InMemoryModelSession, _State


class InMemoryModelUnitOfWork:
    def __init__(self, *, clock: Clock) -> None:
        self._state = _State()
        self._clock = clock
        self._advisory_locks: dict[str, asyncio.Lock] = {}

    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[InMemoryModelSession]:
        return self._open(scope)

    @asynccontextmanager
    async def _open(self, scope: CallerScope) -> AsyncGenerator[InMemoryModelSession]:
        session = InMemoryModelSession(self._state, scope, self._clock, self._advisory_locks)
        try:
            yield session
            session.commit()
        finally:
            session.release()

    def events(self) -> Iterator[tuple[EventDraft, int]]:
        return iter(tuple(self._state.events))
