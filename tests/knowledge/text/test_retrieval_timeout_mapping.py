"""检索超时映射：statement_timeout 取消（裸 asyncpg 或 SQLAlchemy 包装）→ 504；其他错误不伪装。"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import pytest
from knowledge.text.api_steps import expect_problem, query
from knowledge.text.harness import ApiHarness
from knowledge.text.support import CALLER_A, NOW
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError

from ars.domains.knowledge.application.retrieval import RetrievalService
from ars.domains.knowledge.domain import (
    CleanupStatus,
    KnowledgeBase,
    KnowledgeBaseStatus,
    RetrievalMode,
)

pytestmark = pytest.mark.asyncio

KB_ID = uuid4()
TIMEOUT_MESSAGE = "canceling statement due to statement timeout"


class _Bases:
    async def get(self, scope: Any, kb_id: UUID) -> KnowledgeBase:
        return KnowledgeBase(
            caller=CALLER_A,
            kb_id=kb_id,
            name="假知识库",
            retrieval_mode=RetrievalMode.FULLTEXT,
            default_top_k=10,
            target_index_revision=1,
            published_index_revision=1,
            status=KnowledgeBaseStatus.ACTIVE,
            revision=1,
            cleanup_status=CleanupStatus.NOT_REQUIRED,
            created_at=NOW,
            updated_at=NOW,
        )


class _Search:
    def __init__(self, error: BaseException) -> None:
        self._error = error

    async def search(self, scope: Any, request: Any) -> tuple[()]:
        raise self._error


class _Session:
    def __init__(self, error: BaseException) -> None:
        self.bases = _Bases()
        self.search = _Search(error)


class _UnitOfWork:
    def __init__(self, error: BaseException) -> None:
        self._error = error

    def __call__(self, scope: Any) -> Any:
        @asynccontextmanager
        async def session() -> AsyncGenerator[_Session]:
            yield _Session(self._error)

        return session()


def _wrapped_cancel() -> DBAPIError:
    return DBAPIError("SELECT ...", {}, asyncpg.QueryCanceledError(TIMEOUT_MESSAGE))


def _harness_with_error(api: ApiHarness, error: BaseException) -> None:
    api.services.retrieval = RetrievalService(uow=_UnitOfWork(error), clock=api.clock, timeout_ms=5)


async def test_sqlalchemy_wrapped_cancellation_is_504(api: ApiHarness) -> None:
    _harness_with_error(api, _wrapped_cancel())
    response = query(api.client, [str(KB_ID)], "needle")
    body = expect_problem(response, HTTPStatus.GATEWAY_TIMEOUT, "retrieval_timeout")
    assert body["retryable"] is True
    assert "needle" not in response.text


async def test_raw_asyncpg_cancellation_is_504(api: ApiHarness) -> None:
    _harness_with_error(api, asyncpg.QueryCanceledError(TIMEOUT_MESSAGE))
    expect_problem(
        query(api.client, [str(KB_ID)], "needle"), HTTPStatus.GATEWAY_TIMEOUT, "retrieval_timeout"
    )


async def test_other_database_errors_are_not_disguised_as_timeouts(api: ApiHarness) -> None:
    _harness_with_error(api, OperationalError("SELECT ...", {}, Exception("boom")))
    with pytest.raises(DBAPIError):
        query(api.client, [str(KB_ID)], "needle")


async def test_timeout_leaves_no_retrieval_record(api: ApiHarness) -> None:
    _harness_with_error(api, _wrapped_cancel())
    expect_problem(
        query(api.client, [str(KB_ID)], "needle"), HTTPStatus.GATEWAY_TIMEOUT, "retrieval_timeout"
    )
    async with api.postgres.admin_engine.connect() as connection:
        rows = await connection.scalar(text("SELECT count(*) FROM knowledge.retrieval_records"))
    assert rows == 0
