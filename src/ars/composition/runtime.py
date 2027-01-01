"""应用启动编排：expand 迁移 → 三域连接池 → readiness；失败显式报错，关闭幂等。"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from ars.composition.database import DatabasePools, create_pools
from ars.composition.migrations import MigrationBootstrapError, run_expand_migrations
from ars.composition.readiness import ReadinessChecker
from ars.settings import AppSettings


class StartupError(Exception):
    """应用启动失败；只保留脱敏后的迁移细节或异常类型，不回显配置值。"""


@dataclass
class AppRuntime:
    settings: AppSettings
    pools: DatabasePools
    migrations: tuple[str, ...]
    readiness: ReadinessChecker
    closed: bool = False

    async def aclose(self) -> None:
        if self.closed:
            return
        await self.pools.aclose()
        self.closed = True


async def startup(settings: AppSettings) -> AppRuntime:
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
    except Exception as exc:
        await pools.aclose()
        raise _startup_error("composition", exc) from None
    return AppRuntime(
        settings=settings,
        pools=pools,
        migrations=migrations,
        readiness=readiness,
    )


def _startup_error(stage: str, exc: Exception) -> StartupError:
    detail = str(exc) if isinstance(exc, MigrationBootstrapError) else type(exc).__name__
    return StartupError(f"application startup failed during {stage}: {detail}")
