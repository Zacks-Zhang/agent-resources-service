"""基础设施测试支撑：固定时钟、领域样例与两种后端的统一访问。"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.model.domain.models import (
    FinishReason,
    IdempotencyState,
    InvocationStatus,
    Model,
    ModelCapabilities,
    ModelEndpoint,
    RouteCandidate,
    RoutePolicy,
    StoredResponse,
    Usage,
    body_digest,
)
from ars.domains.model.domain.models import ModelInvocation as Invocation
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.infrastructure import InMemoryModelUnitOfWork, PostgresModelUnitOfWork
from ars.domains.model.ports import RoutePublication

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TENANT_ID = "tenant-1"
CALLER_A = CallerScope(tenant_id=TENANT_ID, caller_id="caller-a")
CALLER_B = CallerScope(tenant_id=TENANT_ID, caller_id="caller-b")
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
BODY = b'{"object":"chat.completion"}'


class FixedClock:
    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def monotonic(self) -> float:
        return 0.0

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def make_model(model_id: str = "model-1", *, chat: bool = True) -> Model:
    return Model(
        model_id=model_id,
        display_name=f"Model {model_id}",
        capabilities=ModelCapabilities(
            chat=chat,
            tools=True,
            vision=False,
            embedding=not chat,
            rerank=False,
            json_schema=True,
            stream=False,
        ),
        max_context_tokens=4096,
        max_output_tokens=512,
    )


def make_endpoint(endpoint_id: str = "endpoint-1", *, model_id: str = "model-1") -> ModelEndpoint:
    return ModelEndpoint(
        endpoint_id=endpoint_id,
        model_id=model_id,
        provider_id="direct-model",
        provider_model_id="upstream-model",
        base_url="https://upstream.example.test/v1",
        secret_ref=f"env:UPSTREAM_KEY_{endpoint_id.upper().replace('-', '_')}",
        data_region="us",
    )


def make_publication(
    alias: str = "alias-1", *, model_id: str = "model-1", endpoint_id: str = "endpoint-1"
) -> RoutePublication:
    return RoutePublication(
        alias=alias,
        model_id=model_id,
        candidates=(RouteCandidate(endpoint_id=endpoint_id, weight=1),),
        policy=RoutePolicy(allow_failover=True, data_region="us"),
        published_at=NOW,
    )


def make_invocation(
    invocation_id: UUID, *, alias: str = "alias-1", operation: str = "chat"
) -> Invocation:
    return Invocation(
        invocation_id=invocation_id,
        operation=operation,
        request_hash=DIGEST_A,
        alias=alias,
        status=InvocationStatus.PREPARED,
        usage=Usage.unknown(),
        created_at=NOW,
        route_revision=None,
        endpoint_id=None,
        provider_model_id=None,
        provider_request_id=None,
        finish_reason=None,
        latency_ms=None,
        error_code=None,
        completed_at=None,
    )


def succeeded(invocation: Invocation) -> Invocation:
    return replace(
        invocation,
        status=InvocationStatus.SUCCEEDED,
        route_revision=1,
        endpoint_id="endpoint-1",
        provider_model_id="upstream-model",
        provider_request_id="req-1",
        usage=Usage(prompt_tokens=3, completion_tokens=5, total_tokens=8),
        finish_reason=FinishReason.STOP,
        latency_ms=42,
        completed_at=NOW + timedelta(milliseconds=42),
    )


def failed(invocation: Invocation) -> Invocation:
    return replace(
        invocation,
        status=InvocationStatus.FAILED,
        latency_ms=7,
        error_code="upstream_failed",
        completed_at=NOW + timedelta(milliseconds=7),
    )


def in_progress(
    key: str = "key-1",
    *,
    now: datetime = NOW,
    request_hash: str = DIGEST_B,
    lease: timedelta = timedelta(minutes=5),
) -> StoredResponse:
    """进行中记录：expires_at 是租约终点，必须晚于存储层写入的 created_at。"""
    return StoredResponse(
        operation="chat",
        idempotency_key=key,
        request_hash=request_hash,
        principal_digest=DIGEST_A,
        state=IdempotencyState.IN_PROGRESS,
        http_status=None,
        response_headers={},
        response_body=b"",
        response_digest=None,
        expires_at=now + lease,
    )


def completed(
    key: str = "key-1",
    *,
    now: datetime = NOW,
    request_hash: str = DIGEST_B,
    retention: timedelta = timedelta(hours=24),
) -> StoredResponse:
    return StoredResponse(
        operation="chat",
        idempotency_key=key,
        request_hash=request_hash,
        principal_digest=DIGEST_A,
        state=IdempotencyState.COMPLETED,
        http_status=200,
        response_headers={"content-type": "application/json", "retry-after": "1"},
        response_body=BODY,
        response_digest=body_digest(BODY),
        expires_at=now + retention,
    )


@dataclass
class Backend:
    """契约测试的后端抽象：uow、已提交事件读取与表行计数。"""

    name: str
    uow: Any
    now: datetime
    events: Callable[[], Awaitable[Mapping[tuple[str, str], tuple[int, ...]]]]
    count: Callable[[str], Awaitable[int]]
    open: Callable[[CallerScope], AbstractAsyncContextManager[Any]]
    expire_idempotency: Callable[[], Awaitable[None]]


def memory_backend() -> Backend:
    clock = FixedClock()
    uow = InMemoryModelUnitOfWork(clock=clock)

    async def events() -> Mapping[tuple[str, str], tuple[int, ...]]:
        grouped: dict[tuple[str, str], list[int]] = {}
        for draft, seq in uow.events():
            grouped.setdefault((draft.event_type, draft.aggregate.aggregate_id), []).append(seq)
        return {key: tuple(value) for key, value in grouped.items()}

    async def count(table: str) -> int:
        return len(getattr(uow._state, _TABLES[table]))

    async def expire_idempotency() -> None:
        clock.advance(timedelta(hours=48))

    return Backend(
        name="memory",
        uow=uow,
        now=NOW,
        events=events,
        count=count,
        open=uow,
        expire_idempotency=expire_idempotency,
    )


async def postgres_backend(
    factory: async_sessionmaker[AsyncSession], admin_factory: async_sessionmaker[AsyncSession]
) -> Backend:
    """PostgreSQL 后端：存储层用数据库 clock_timestamp() 写 created_at/completed_at，
    因此样例时间必须锚定到数据库当前时间，而不能用冻结的 NOW（否则租约早于 created_at）。"""

    uow = PostgresModelUnitOfWork(factory)
    async with admin_factory() as session:
        anchor = await session.scalar(text("SELECT clock_timestamp()"))
    if not isinstance(anchor, datetime):
        raise TypeError("clock_timestamp() must return a datetime")

    async def read_events() -> Mapping[tuple[str, str], tuple[int, ...]]:
        async with admin_factory() as session:
            rows = await session.execute(
                text(
                    "SELECT event_type, aggregate_id, aggregate_seq FROM model.model_events "
                    "ORDER BY aggregate_id, aggregate_seq"
                )
            )
        grouped: dict[tuple[str, str], list[int]] = {}
        for event_type, aggregate_id, seq in rows:
            grouped.setdefault((event_type, aggregate_id), []).append(seq)
        return {key: tuple(value) for key, value in grouped.items()}

    async def count(table: str) -> int:
        async with admin_factory() as session:
            value = await session.scalar(text(f"SELECT count(*) FROM model.{table}"))
        return int(value or 0)

    async def expire_idempotency() -> None:
        async with admin_factory() as session, session.begin():
            for state, assignments in (
                ("in_progress", "created_at = now() - interval '1 hour'"),
                (
                    "completed",
                    "created_at = now() - interval '1 hour', "
                    "completed_at = now() - interval '2 seconds'",
                ),
            ):
                await session.execute(
                    text(
                        "UPDATE model.model_idempotency SET "
                        + assignments
                        + ", expires_at = now() - interval '1 second' WHERE state = :state"
                    ),
                    {"state": state},
                )

    return Backend(
        name="postgres",
        uow=uow,
        now=anchor,
        events=read_events,
        count=count,
        open=uow,
        expire_idempotency=expire_idempotency,
    )


_TABLES = {
    "models": "models",
    "model_endpoints": "endpoints",
    "model_aliases": "aliases",
    "route_revisions": "revisions",
    "model_invocations": "invocations",
    "model_idempotency": "idempotency",
    "model_events": "events",
}
