"""MemorySpace 用例：管理员创建与 caller 内读取。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING

from ars.domains.memory.application.access import MEMORY_ADMIN_SCOPE, MEMORY_SCOPE, require_scopes
from ars.domains.memory.application.unit_of_work import (
    CommandResult,
    IdempotentCommand,
    MemorySession,
    MemoryUnitOfWork,
    execute_idempotent,
)
from ars.domains.memory.application.views import space_view
from ars.domains.memory.domain.enums import SpaceStatus
from ars.domains.memory.domain.errors import SpaceAlreadyExists, SpaceNotFound
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import MemorySpace
from ars.domains.memory.domain.ports import Clock
from ars.domains.memory.domain.scope import CallerScope

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal


async def touch_space(
    tx: MemorySession, scope: CallerScope, space: MemorySpace, *, now: datetime
) -> MemorySpace:
    """提升 space revision（已持行锁）：item 内容变化后让搜索缓存键失效，跨进程同样生效。"""

    bumped = replace(space, revision=space.revision + 1, updated_at=now)
    await tx.spaces.update(bumped, expected_revision=space.revision)
    return bumped


class MemorySpaceService:
    def __init__(self, *, uow: MemoryUnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def create(
        self,
        principal: MemoryPrincipal,
        *,
        space_id: str,
        retention_days: int | None,
        idempotency_key: str,
    ) -> CommandResult:
        require_scopes(principal, MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)
        request = {"space_id": space_id, "retention_days": retention_days}
        async with self._uow(principal.caller) as tx:
            return await execute_idempotent(
                tx,
                principal.caller,
                command=IdempotentCommand(
                    operation="space.create",
                    idempotency_key=idempotency_key,
                    request=request,
                    principal_digest=principal.owner_digest,
                    space_id=space_id,
                ),
                action=lambda: self._create(tx, principal.caller, space_id, retention_days),
            )

    async def _create(
        self, tx: MemorySession, scope: CallerScope, space_id: str, retention_days: int | None
    ) -> CommandResult:
        # 先锁空间身份：并发创建同一 space_id 的请求串行化，后者稳定得到 SpaceAlreadyExists。
        await tx.spaces.lock_identity(scope, space_id)
        if await tx.spaces.get_for_update(scope, space_id) is not None:
            raise SpaceAlreadyExists()
        now = self._clock.now()
        space = MemorySpace(
            caller=scope,
            space_id=space_id,
            status=SpaceStatus.ACTIVE,
            retention_days=retention_days,
            revision=1,
            created_at=now,
            updated_at=now,
        )
        await tx.spaces.insert(space)
        await tx.events.append(
            memory_event(
                scope,
                space_id,
                "memory.space.created",
                {
                    "space_id": space_id,
                    "status": SpaceStatus.ACTIVE.value,
                    "revision": 1,
                    "retention_days": retention_days,
                },
                occurred_at=now,
            )
        )
        return CommandResult(status_code=201, body=space_view(space), replayed=False)

    async def get(self, principal: MemoryPrincipal, space_id: str) -> dict[str, object]:
        """forgotten 空间仍返回 200（status=forgotten），便于调用方观察遗忘结果。"""

        require_scopes(principal, MEMORY_SCOPE)
        async with self._uow(principal.caller) as tx:
            space = await tx.spaces.get(principal.caller, space_id)
        if space is None:
            raise SpaceNotFound()
        return space_view(space)
