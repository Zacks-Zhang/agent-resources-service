"""知识文本测试共享夹具：会话级 PostgreSQL + MinIO，每个测试从空 schema 开始。"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator

import pytest
import pytest_asyncio
from integration.persistence.s3 import S3Client
from knowledge.text.harness import ApiHarness, KnowledgeStack, build_api_harness, build_stack
from knowledge.text.runtime import (
    KnowledgePostgres,
    start_knowledge_postgres,
    truncate_knowledge,
)

__all__ = ["api", "clean_knowledge", "knowledge_postgres", "s3", "stack"]


@pytest_asyncio.fixture(scope="session")
async def knowledge_postgres() -> AsyncIterator[KnowledgePostgres]:
    postgres = await start_knowledge_postgres()
    try:
        yield postgres
    finally:
        await postgres.stop()


@pytest_asyncio.fixture
async def clean_knowledge(knowledge_postgres: KnowledgePostgres) -> AsyncIterator[None]:
    """数据库测试请求此夹具：开始前与结束后都清空 knowledge schema。"""

    await truncate_knowledge(knowledge_postgres.admin_engine)
    yield
    await truncate_knowledge(knowledge_postgres.admin_engine)


@pytest.fixture
def s3(knowledge_postgres: KnowledgePostgres) -> Iterator[S3Client]:
    yield knowledge_postgres.s3_client()


@pytest_asyncio.fixture
async def stack(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> AsyncIterator[KnowledgeStack]:
    """每个测试一套空库 + 真实服务层（关闭后台调度）。"""

    yield build_stack(knowledge_postgres)


@pytest_asyncio.fixture
async def api(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> AsyncIterator[ApiHarness]:
    """每个测试一套真实 FastAPI 入口；client 在 with 期间保持事件循环存活。"""

    harness = build_api_harness(knowledge_postgres)
    with harness.client:
        yield harness
