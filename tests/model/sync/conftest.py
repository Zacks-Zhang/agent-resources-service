"""Shared PostgreSQL fixtures and background cleanup for the model domain tests."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable

import pytest_asyncio
from model.sync.runtime import ModelPostgres, start_model_postgres, truncate_model

__all__ = ["background", "clean_model", "model_postgres"]

Closer = Callable[[], Awaitable[None]]


class BackgroundCloser:
    """测试内登记需要在用例结束时关闭的后台资源（假上游、HTTP 连接池等）。"""

    def __init__(self) -> None:
        self._closers: list[Closer] = []

    def add(self, closer: Closer) -> None:
        self._closers.append(closer)

    async def close_all(self) -> None:
        while self._closers:
            await self._closers.pop()()


@pytest_asyncio.fixture(scope="session")
async def model_postgres() -> AsyncIterator[ModelPostgres]:
    postgres = await start_model_postgres()
    try:
        yield postgres
    finally:
        await postgres.stop()


@pytest_asyncio.fixture
async def clean_model(model_postgres: ModelPostgres) -> AsyncIterator[None]:
    """Database tests request this to start from an empty model schema."""

    await truncate_model(model_postgres.admin_engine)
    yield
    await truncate_model(model_postgres.admin_engine)


@pytest_asyncio.fixture(autouse=True)
async def background() -> AsyncIterator[BackgroundCloser]:
    """每个用例结束后按登记的逆序关闭后台资源，避免跨用例泄漏连接或线程。"""

    closer = BackgroundCloser()
    yield closer
    await closer.close_all()
