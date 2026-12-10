"""事务与 RLS 身份设置：每个事务只服务一个 CallerScope；仓储绝不提交或回滚。"""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import CursorResult, Result
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.knowledge.domain.scope import CallerScope


@asynccontextmanager
async def caller_transaction(
    factory: async_sessionmaker[AsyncSession], scope: CallerScope
) -> AsyncGenerator[AsyncSession]:
    """开启事务并以参数化 set_config 设置事务级 RLS 身份；提交即线性化点。"""

    async with factory() as session, session.begin():
        await session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": scope.tenant_id},
        )
        await session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": scope.caller_id},
        )
        yield session


def scope_parameters(scope: CallerScope) -> dict[str, object]:
    return {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id}


def text_value(row: Mapping[str, object], name: str) -> str:
    value = row[name]
    if not isinstance(value, str):
        raise TypeError(f"{name} must be text")
    return value


def optional_text(row: Mapping[str, object], name: str) -> str | None:
    value = row[name]
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{name} must be text or null")
    return value


def int_value(row: Mapping[str, object], name: str) -> int:
    value = row[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    return value


def optional_int(row: Mapping[str, object], name: str) -> int | None:
    return None if row[name] is None else int_value(row, name)


def float_value(row: Mapping[str, object], name: str) -> float:
    value = row[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    return float(value)


def datetime_value(row: Mapping[str, object], name: str) -> datetime:
    value = row[name]
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime")
    return value


def optional_datetime(row: Mapping[str, object], name: str) -> datetime | None:
    value = row[name]
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime or null")
    return value


def uuid_value(row: Mapping[str, object], name: str) -> UUID:
    value = row[name]
    if not isinstance(value, UUID):
        raise TypeError(f"{name} must be a UUID")
    return value


def uuid_tuple_value(row: Mapping[str, object], name: str) -> tuple[UUID, ...]:
    value = row[name]
    if not isinstance(value, list) or any(not isinstance(item, UUID) for item in value):
        raise TypeError(f"{name} must be an array of UUIDs")
    return tuple(value)


def json_object_value(row: Mapping[str, object], name: str) -> dict[str, object]:
    """asyncpg 把 jsonb 列解码为 JSON 文本；统一还原为 JSON object。"""

    value = row[name]
    decoded: object = json.loads(value) if isinstance(value, str) else value
    if not isinstance(decoded, dict):
        raise TypeError(f"{name} must be a JSON object")
    return dict(decoded)


def row_count(result: Result[object]) -> int:
    """UPDATE/DELETE 语句返回 CursorResult；rowcount 用于 CAS 与幂等插入计数。"""

    if not isinstance(result, CursorResult):
        raise TypeError("statement must return a cursor result")
    return result.rowcount
