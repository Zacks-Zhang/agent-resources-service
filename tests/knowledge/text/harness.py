"""真实装配：FastAPI + knowledge router + 真实服务 + 真实 PostgreSQL/MinIO。

默认关闭后台调度，由测试手动驱动 worker；需要验证后台路径时显式打开。
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from knowledge.text.runtime import KnowledgePostgres
from knowledge.text.support import HMAC_KEY, NOW, ActorIdentity, StaticClock, make_identity
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from ars.domains.knowledge.api import (
    KnowledgeServiceDependencies,
    KnowledgeServices,
    build_services,
    router,
)
from ars.domains.knowledge.api.auth import KernelActorVerifier
from ars.domains.knowledge.api.services import ServiceOptions
from ars.domains.knowledge.infrastructure import S3ObjectStore
from ars.domains.mcp.api.auth import CallerScopeAuthenticator
from ars.kernel.identity import CallerActorVerifier

LOCAL_PASSWORD = "local-only-password"
S3_ACCESS_KEY = "ars_minio"
DEFAULT_TIMEOUT_MS = 3000
UPLOAD_URL_TTL_SECONDS = 600


@dataclass(frozen=True)
class HarnessOptions:
    clock: StaticClock | None = None
    identity: ActorIdentity | None = None
    with_verifier: bool = True
    schedule_background: bool = False
    retrieval_timeout_ms: int = DEFAULT_TIMEOUT_MS
    objects: S3ObjectStore | None = None


@dataclass
class KnowledgeStack:
    """服务层装配：services 供 worker/用例直接驱动；objects 指向真实 MinIO。"""

    services: KnowledgeServices
    clock: StaticClock
    objects: S3ObjectStore
    postgres: KnowledgePostgres


@dataclass
class ApiHarness:
    """真实 FastAPI 入口：所有 HTTP 证据都经 client 发出。"""

    app: FastAPI
    client: TestClient
    services: KnowledgeServices
    clock: StaticClock
    identity: ActorIdentity
    postgres: KnowledgePostgres


def object_store(postgres: KnowledgePostgres, **changes: Any) -> S3ObjectStore:
    return object_store_from(postgres.s3_endpoint, postgres.bucket, **changes)


def object_store_from(endpoint: str, bucket: str, **changes: Any) -> S3ObjectStore:
    """独立进程只凭 endpoint/bucket 装配对象存储。"""

    arguments: dict[str, Any] = {
        "endpoint": endpoint,
        "bucket": bucket,
        "access_key": S3_ACCESS_KEY,
        "secret_key": LOCAL_PASSWORD,
    }
    return S3ObjectStore(**{**arguments, **changes})


def services_from_factory(
    factory: async_sessionmaker[AsyncSession],
    objects: S3ObjectStore,
    options: HarnessOptions,
) -> KnowledgeServices:
    verifier = None
    if options.identity is not None and options.with_verifier:
        verifier = KernelActorVerifier(CallerActorVerifier(options.identity.fact_source))
    clock = options.clock or StaticClock()
    return build_services(
        KnowledgeServiceDependencies(
            factory=factory,
            clock=clock,
            objects=objects,
            cursor_key=HMAC_KEY,
            options=ServiceOptions(
                actor_verifier=verifier,
                schedule_background=options.schedule_background,
                retrieval_timeout_ms=options.retrieval_timeout_ms,
                upload_url_ttl_seconds=UPLOAD_URL_TTL_SECONDS,
            ),
        )
    )


def build_stack(
    postgres: KnowledgePostgres, options: HarnessOptions = HarnessOptions()
) -> KnowledgeStack:
    """独立进程也可用：只依赖 session factory 与对象存储参数。"""

    clock = options.clock or StaticClock()
    selected = replace(options, clock=clock)
    store = options.objects or object_store(postgres)
    services = services_from_factory(postgres.app_factory, store, selected)
    return KnowledgeStack(services, clock, store, postgres)


def build_api_harness(
    postgres: KnowledgePostgres, options: HarnessOptions = HarnessOptions()
) -> ApiHarness:
    """装配 router、服务与认证器；HMAC 密钥通过 app.state 注入，不依赖环境变量。"""

    identity = options.identity or make_identity()
    clock = options.clock or StaticClock()
    selected = replace(options, identity=identity, clock=clock)
    store = selected.objects or object_store(postgres)
    services = services_from_factory(postgres.app_factory, store, selected)
    app = FastAPI()
    app.include_router(router)
    app.state.knowledge_services = services
    app.state.knowledge_caller_scope_authenticator = CallerScopeAuthenticator(
        key=HMAC_KEY, clock=lambda: NOW
    )
    return ApiHarness(
        app=app,
        client=TestClient(app),
        services=services,
        clock=clock,
        identity=identity,
        postgres=postgres,
    )


class LoopRunner:
    """为同步测试步骤提供持久事件循环；连接始终在同一循环内创建与释放。"""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._engines: list[AsyncEngine] = []

    def run(self, coroutine: Any) -> Any:
        return self.loop.run_until_complete(coroutine)

    def factory(
        self, postgres: KnowledgePostgres, user: str = "knowledge_app"
    ) -> async_sessionmaker[AsyncSession]:
        engine = create_async_engine(postgres.url(user), poolclass=NullPool)
        self._engines.append(engine)
        return async_sessionmaker(engine, expire_on_commit=False)

    def close(self) -> None:
        async def dispose() -> None:
            for engine in self._engines:
                await engine.dispose()

        self.run(dispose())
        self.loop.close()
