"""Shared PostgreSQL fixtures for the manual memory domain tests."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest_asyncio
from memory.manual.runtime import MemoryPostgres, start_memory_postgres, truncate_memory

__all__ = ["memory_postgres"]


@pytest_asyncio.fixture(scope="session")
async def memory_postgres() -> AsyncIterator[MemoryPostgres]:
    postgres = await start_memory_postgres()
    try:
        yield postgres
    finally:
        await postgres.stop()


@pytest_asyncio.fixture
async def clean_memory(memory_postgres: MemoryPostgres) -> AsyncIterator[None]:
    """Database tests request this to start from an empty memory schema."""

    await truncate_memory(memory_postgres.admin_engine)
    yield
    await truncate_memory(memory_postgres.admin_engine)
