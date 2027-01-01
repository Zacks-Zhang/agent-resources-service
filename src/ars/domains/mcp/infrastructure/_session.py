"""事务与 RLS 身份设置：每个事务只服务一个 CallerScope。"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.domain.scope import CallerScope


@asynccontextmanager
async def caller_transaction(
    factory: async_sessionmaker[AsyncSession], scope: CallerScope
) -> AsyncGenerator[AsyncSession]:
    """开启事务并设置事务级 RLS 身份；提交即线性化点。"""

    async with factory() as session, session.begin():
        await session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": scope.tenant_id},
        )
        await session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": scope.caller_id},
        )
        await session.execute(
            text("SELECT set_config('app.workspace_id', :workspace_id, true)"),
            {"workspace_id": scope.workspace_id},
        )
        yield session


@asynccontextmanager
async def plain_transaction(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession]:
    """无 RLS 身份的事务，用于系统级 signing key 事实。"""

    async with factory() as session, session.begin():
        yield session


def text_value(row: Any, name: str) -> str:
    value = row[name]
    if not isinstance(value, str):
        raise TypeError(f"{name} must be text")
    return value


def optional_text(row: Any, name: str) -> str | None:
    value = row[name]
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{name} must be text or null")
    return value


def int_value(row: Any, name: str) -> int:
    value = row[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    return value


def bool_value(row: Any, name: str) -> bool:
    value = row[name]
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a boolean")
    return value


def datetime_value(row: Any, name: str) -> datetime:
    value = row[name]
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime")
    return value


def optional_datetime(row: Any, name: str) -> datetime | None:
    value = row[name]
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime or null")
    return value


def uuid_value(row: Any, name: str) -> UUID:
    value = row[name]
    if not isinstance(value, UUID):
        raise TypeError(f"{name} must be a UUID")
    return value
