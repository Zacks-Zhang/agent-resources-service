"""进程内模型状态与事务会话：待提交层、可重入事务锁、aborted 语义与唯一冲突检测。"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from asyncpg.exceptions import InFailedSQLTransactionError
from sqlalchemy.exc import DBAPIError

from ars.domains.model.domain.models import (
    Model,
    ModelAlias,
    ModelEndpoint,
    ModelInvocation,
    RouteRevision,
    StoredResponse,
)
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import Clock
from ars.kernel.events.models import EventDraft

from ._memory_keys import _DELETED, Key, _event_key, _integrity
from .in_memory_records import (
    InMemoryEventOutbox,
    InMemoryIdempotencyStore,
    InMemoryInvocationRepository,
    InMemoryRegistryRepository,
)

_Scope = tuple[str, str]
_COLLECTIONS = ("models", "endpoints", "aliases", "revisions", "invocations", "idempotency")


@dataclass
class _State:
    models: dict[Key, Model] = field(default_factory=dict)
    endpoints: dict[Key, ModelEndpoint] = field(default_factory=dict)
    aliases: dict[Key, ModelAlias] = field(default_factory=dict)
    revisions: dict[Key, RouteRevision] = field(default_factory=dict)
    invocations: dict[Key, ModelInvocation] = field(default_factory=dict)
    idempotency: dict[Key, StoredResponse] = field(default_factory=dict)
    events: list[tuple[EventDraft, int]] = field(default_factory=list)


class InMemoryModelSession:
    """同一事务绑定的仓储束；commit 原子应用待提交写入，rollback 丢弃并释放锁。"""

    def __init__(
        self,
        state: _State,
        scope: CallerScope,
        clock: Clock,
        advisory_locks: dict[str, asyncio.Lock],
    ) -> None:
        self.scope = scope
        self._state = state
        self._clock = clock
        self._advisory_locks = advisory_locks
        self._pending: dict[str, dict[Key, Any]] = {name: {} for name in _COLLECTIONS}
        self._inserted: set[tuple[str, Key]] = set()
        self._deleted: set[tuple[str, Key]] = set()
        self._pending_events: list[tuple[EventDraft, int]] = []
        self._held: list[asyncio.Lock] = []
        self._held_materials: set[str] = set()
        self._aborted = False
        self.registry = InMemoryRegistryRepository(self)
        self.invocations = InMemoryInvocationRepository(self)
        self.idempotency = InMemoryIdempotencyStore(self)
        self.events = InMemoryEventOutbox(self)

    def view(self, name: str) -> dict[Key, Any]:
        self.ensure_active()
        merged = dict(getattr(self._state, name).items())
        for key, value in self._pending[name].items():
            if value is _DELETED:
                merged.pop(key, None)
            else:
                merged[key] = value
        return merged

    def put(self, name: str, key: Key, value: Any) -> None:
        self.ensure_active()
        self._pending[name][key] = value

    def put_new(self, name: str, key: Key, value: Any) -> None:
        """插入语义：提交时若另一事务已先插入同键则视为唯一冲突。"""

        self.ensure_active()
        self._inserted.add((name, key))
        self.put(name, key, value)

    def delete(self, name: str, key: Key) -> None:
        self.ensure_active()
        self._deleted.add((name, key))
        self._pending[name][key] = _DELETED

    def next_seq(self, aggregate_key: Key) -> int:
        highest = max(
            (seq for draft, seq in self._state.events if _event_key(draft) == aggregate_key),
            default=0,
        )
        pending = max(
            (seq for draft, seq in self._pending_events if _event_key(draft) == aggregate_key),
            default=0,
        )
        return max(highest, pending) + 1

    def queue_event(self, draft: EventDraft, seq: int) -> None:
        self.ensure_active()
        known = {item.event_id for item, _ in self._state.events}
        known.update(item.event_id for item, _ in self._pending_events)
        if draft.event_id in known:
            raise _integrity(self, "model_events")
        self._pending_events.append((draft, seq))

    async def lock(self, material: str) -> None:
        """事务级锁可重入：同一事务内重复锁同一键空间直接返回，与行锁/advisory lock 语义一致。"""

        if material in self._held_materials:
            return
        lock = self._advisory_locks.setdefault(material, asyncio.Lock())
        await lock.acquire()
        self._held.append(lock)
        self._held_materials.add(material)

    def ensure_active(self) -> None:
        """与 PostgreSQL 一致：唯一冲突后事务进入 aborted 状态，后续语句一律失败直到回滚。"""

        if self._aborted:
            raise DBAPIError(
                "SELECT 1",
                {},
                InFailedSQLTransactionError(
                    "current transaction is aborted, commands ignored until "
                    "end of transaction block"
                ),
            )

    def abort(self) -> None:
        self._aborted = True

    async def lock_alias(self, key: Key) -> None:
        await self.lock("alias:" + ":".join(key))

    def commit(self) -> None:
        if self._aborted:
            # PostgreSQL 对 aborted 事务执行 COMMIT 等价于 ROLLBACK，不报错。
            return
        for name, key in self._inserted:
            if key in getattr(self._state, name) and (name, key) not in self._deleted:
                raise _integrity(self, name)
        for name in _COLLECTIONS:
            target = getattr(self._state, name)
            for key, value in self._pending[name].items():
                if value is _DELETED:
                    target.pop(key, None)
                else:
                    target[key] = value
        self._state.events.extend(self._pending_events)

    def release(self) -> None:
        while self._held:
            self._held.pop().release()

    def now(self) -> datetime:
        return self._clock.now()
