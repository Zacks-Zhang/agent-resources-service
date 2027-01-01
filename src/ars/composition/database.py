"""按域数据库连接池：identity/memory/mcp 各自独立的 async_sessionmaker。"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from ars.settings import AppSettings


@dataclass
class DomainPool:
    """单个域的运行时连接池；迁移 DSN 不用于构造任何连接池。"""

    domain: str
    engine: AsyncEngine
    factory: async_sessionmaker[AsyncSession]
    closed: bool = False


@dataclass(frozen=True)
class DatabasePools:
    """identity/memory/mcp 三个独立连接池；aclose 顺序释放且幂等。"""

    identity: DomainPool
    memory: DomainPool
    mcp: DomainPool

    @property
    def closed(self) -> bool:
        return self.identity.closed and self.memory.closed and self.mcp.closed

    async def aclose(self) -> None:
        for pool in (self.identity, self.memory, self.mcp):
            if not pool.closed:
                await pool.engine.dispose()
                pool.closed = True


def create_pools(settings: AppSettings) -> DatabasePools:
    return DatabasePools(
        identity=_create_pool("identity", settings.identity_database_url, settings),
        memory=_create_pool("memory", settings.memory_database_url, settings),
        mcp=_create_pool("mcp", settings.mcp_database_url, settings),
    )


def _create_pool(domain: str, database_url: str, settings: AppSettings) -> DomainPool:
    database = settings.database
    engine = create_async_engine(
        database_url,
        pool_size=database.pool_size,
        max_overflow=database.max_overflow,
        pool_timeout=database.pool_timeout_seconds,
        pool_recycle=database.pool_recycle_seconds,
        pool_pre_ping=True,
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    return DomainPool(domain=domain, engine=engine, factory=factory)
