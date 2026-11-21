import uuid
from collections.abc import AsyncIterator, Iterator

import pytest
import pytest_asyncio
from integration.kernel.runtime import (
    CallerScope,
    KernelPostgres,
    start_kernel_postgres,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool


@pytest.fixture(scope="session")
def kernel_postgres() -> Iterator[KernelPostgres]:
    runtime = start_kernel_postgres("integration")
    try:
        yield runtime
    finally:
        runtime.stop()


@pytest.fixture
def caller_scope() -> CallerScope:
    suffix = uuid.uuid4().hex
    return CallerScope(tenant_id=f"tenant-{suffix}", caller_id=f"caller-{suffix}")


@pytest_asyncio.fixture
async def session_factory(
    kernel_postgres: KernelPostgres,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(kernel_postgres.application_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()
