"""应用启动编排：迁移 → 连接池 → readiness 与 memory/identity/mcp 接线；失败显式报错，关闭幂等。"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from ars.composition.clock import SystemClock
from ars.composition.database import DatabasePools, create_pools
from ars.composition.identity import PostgresIdentityFence
from ars.composition.mcp import McpPortOverrides, build_mcp_services
from ars.composition.memory import MemoryWiring, build_memory_services
from ars.composition.migrations import MigrationBootstrapError, run_expand_migrations
from ars.composition.readiness import ReadinessChecker
from ars.domains.mcp.api.auth import CallerScopeAuthenticator
from ars.domains.mcp.api.container import McpControlPlaneServices
from ars.domains.memory.application.services import MemoryServices
from ars.settings import AppSettings


class StartupError(Exception):
    """应用启动失败；只保留脱敏后的迁移细节或异常类型，不回显配置值。"""


@dataclass
class AppRuntime:
    settings: AppSettings
    pools: DatabasePools
    migrations: tuple[str, ...]
    readiness: ReadinessChecker
    memory_services: MemoryServices
    memory_caller_scope_authenticator: CallerScopeAuthenticator
    mcp_services: McpControlPlaneServices
    mcp_caller_scope_authenticator: CallerScopeAuthenticator
    closed: bool = False

    async def aclose(self) -> None:
        if self.closed:
            return
        await self.pools.aclose()
        self.closed = True


async def startup(
    settings: AppSettings, *, mcp_ports: McpPortOverrides | None = None
) -> AppRuntime:
    try:
        migrations = await asyncio.to_thread(run_expand_migrations, settings)
    except Exception as exc:
        raise _startup_error("expand migrations", exc) from None
    try:
        pools = create_pools(settings)
    except Exception as exc:
        raise _startup_error("composition", exc) from None
    try:
        readiness = ReadinessChecker(pools, settings.readiness_timeout_seconds)
        clock = SystemClock()
        identity_fence = PostgresIdentityFence(pools.identity.factory)
        memory: MemoryWiring = build_memory_services(settings, pools, identity_fence, clock)
        mcp = build_mcp_services(settings, pools, clock, mcp_ports)
    except Exception as exc:
        await pools.aclose()
        raise _startup_error("composition", exc) from None
    return AppRuntime(
        settings=settings,
        pools=pools,
        migrations=migrations,
        readiness=readiness,
        memory_services=memory.services,
        memory_caller_scope_authenticator=memory.caller_scope_authenticator,
        mcp_services=mcp.services,
        mcp_caller_scope_authenticator=mcp.caller_scope_authenticator,
    )


def _startup_error(stage: str, exc: Exception) -> StartupError:
    detail = str(exc) if isinstance(exc, MigrationBootstrapError) else type(exc).__name__
    return StartupError(f"application startup failed during {stage}: {detail}")
