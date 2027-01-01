"""identity 生产适配：事务级 caller GUC 作用域与 fail-closed 的 PostgresIdentityFence。"""

# fmt: off
from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.identity import AuthenticatedCaller, fence

__all__ = ["PostgresIdentityFence", "identity_transaction"]


@asynccontextmanager
async def identity_transaction(factory: async_sessionmaker[AsyncSession],
                               caller: AuthenticatedCaller) -> AsyncGenerator[AsyncSession]:
    """在 identity 事务内设置事务级 app.tenant_id/app.caller_id GUC。"""
    async with factory() as session, session.begin():
        await session.execute(text(
            "SELECT set_config('app.tenant_id', :tenant_id, true), "
            "set_config('app.caller_id', :caller_id, true)"),
            {"tenant_id": caller.tenant_id, "caller_id": caller.caller_id})
        yield session


class PostgresIdentityFence:
    """IdentityFencePort 的 PostgreSQL 实现：每次读取独立事务并设置 caller GUC。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def get_current(self, requirement: fence.FenceRequirement, *,
                          now: datetime | None = None) -> fence.FenceDecision:
        try:
            async with identity_transaction(self._factory, requirement.caller) as session:
                repository = fence.IdentityFenceRepository(session)
                return await repository.get_current(requirement, now=now)
        except (fence.FenceRejected, fence.FenceUnavailable):
            raise
        except Exception:
            raise fence.FenceUnavailable() from None

    async def fresh_second_read(self, requirement: fence.FenceRequirement,
                                previous: fence.FenceDecision, *,
                                now: datetime | None = None) -> fence.FenceDecision:
        try:
            async with identity_transaction(self._factory, requirement.caller) as session:
                repository = fence.IdentityFenceRepository(session, self._factory)
                return await repository.fresh_second_read(requirement, previous, now=now)
        except (fence.FenceRejected, fence.FenceUnavailable):
            raise
        except Exception:
            raise fence.FenceUnavailable() from None
# fmt: on
