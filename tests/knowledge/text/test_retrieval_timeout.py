"""检索 bounded timeout：真实 PostgreSQL 取消超时语句；sqlstate 57014 是映射为 504 的依据。"""

from __future__ import annotations

import asyncpg
import pytest
from knowledge.text.runtime import KnowledgePostgres, caller_transaction
from knowledge.text.support import CALLER_A
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.asyncio

TIMEOUT_MS = 10
SLEEP_SECONDS = 0.2
CANCELLED_SQLSTATE = "57014"


async def test_statement_timeout_cancels_a_slow_query(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    """SET LOCAL statement_timeout 在事务内生效；pg_sleep 超时后被服务端取消。"""

    async with caller_transaction(knowledge_postgres.app_factory, CALLER_A) as session:
        await session.execute(text(f"SET LOCAL statement_timeout = {TIMEOUT_MS}"))
        with pytest.raises(DBAPIError) as raised:
            await session.execute(text("SELECT pg_sleep(:seconds)"), {"seconds": SLEEP_SECONDS})
    # SQLAlchemy 的 asyncpg 适配层把 QueryCanceledError 包装为通用 Error；稳定判据是 sqlstate。
    orig = raised.value.orig
    assert orig is not None
    assert getattr(orig, "sqlstate", None) == CANCELLED_SQLSTATE
    assert isinstance(orig.__cause__, asyncpg.QueryCanceledError)


async def test_raw_asyncpg_reports_query_canceled_error(
    knowledge_postgres: KnowledgePostgres,
) -> None:
    """裸 asyncpg 连接下同一语句直接以 asyncpg.QueryCanceledError 暴露。"""

    connection = await asyncpg.connect(
        user="knowledge_app",
        password="local-only-password",
        database="ars_persistence",
        host="127.0.0.1",
        port=knowledge_postgres.postgres_port,
    )
    try:
        with pytest.raises(asyncpg.QueryCanceledError) as raised:
            async with connection.transaction():
                await connection.execute(f"SET LOCAL statement_timeout = {TIMEOUT_MS}")
                await connection.fetchrow(f"SELECT pg_sleep({SLEEP_SECONDS})")
        assert raised.value.sqlstate == CANCELLED_SQLSTATE
    finally:
        await connection.close()


async def test_statement_timeout_is_scoped_to_the_transaction(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    """超时设置不泄漏到下一个事务：后续快照语句正常完成。"""

    async with caller_transaction(knowledge_postgres.app_factory, CALLER_A) as session:
        await session.execute(text(f"SET LOCAL statement_timeout = {TIMEOUT_MS}"))
    async with caller_transaction(knowledge_postgres.app_factory, CALLER_A) as session:
        value = await session.scalar(text("SELECT 1"))
    assert value == 1
