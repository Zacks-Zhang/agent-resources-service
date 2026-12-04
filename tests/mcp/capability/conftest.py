"""Shared PostgreSQL fixtures for MCP capability control plane tests."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest_asyncio
from mcp.capability.runtime import McpPostgres, start_mcp_postgres, truncate_mcp

__all__ = ["mcp_postgres"]


@pytest_asyncio.fixture(scope="session")
async def mcp_postgres() -> AsyncIterator[McpPostgres]:
    postgres = await start_mcp_postgres()
    try:
        yield postgres
    finally:
        await postgres.stop()


@pytest_asyncio.fixture
async def clean_mcp(mcp_postgres: McpPostgres) -> AsyncIterator[None]:
    """Database tests request this to start from an empty MCP schema."""
    await truncate_mcp(mcp_postgres.admin_engine)
    yield
    await truncate_mcp(mcp_postgres.admin_engine)
