from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator

import pytest
import pytest_asyncio
from integration.kernel.identity.runtime import (
    IdentityPostgres,
    IdentityScope,
    start_identity_postgres,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool


@pytest.fixture(scope="session")
def identity_postgres() -> Iterator[IdentityPostgres]:
    runtime = start_identity_postgres("multinode")
    try:
        yield runtime
    finally:
        runtime.stop()


@pytest.fixture
def identity_scope() -> IdentityScope:
    suffix = uuid.uuid4().hex
    return IdentityScope(tenant_id=f"tenant-{suffix}", caller_id=f"caller-{suffix}")


@pytest_asyncio.fixture
async def session_factory(
    identity_postgres: IdentityPostgres,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(identity_postgres.application_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def administrator_factory(
    identity_postgres: IdentityPostgres,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(identity_postgres.administrator_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()
