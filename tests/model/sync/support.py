"""模型域 API 测试支撑：真实 PostgreSQL + 真实服务 + 本地假上游 + 真实 FastAPI 入口。

注册表写入经真实管理端点完成（管理员令牌），调用经 TestClient 进入 router；假上游是真实
本地 HTTP 服务器，direct-model 经完整 egress 策略、连接池与 send_once 路径访问它。
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from model.sync.runtime import ModelPostgres
from model.sync.upstream import (
    CHAT_PATH,
    EMBEDDINGS_PATH,
    RERANK_PATH,
    FakeUpstream,
    LoopbackResolver,
    LoopbackTransport,
    ScriptedResponse,
)
from sqlalchemy import text

from ars.domains.mcp.api.auth import SCOPE_HEADER, CallerScopeAuthenticator, encode_scope_token
from ars.domains.model.api import ModelServiceDependencies, ModelServices, build_services, router
from ars.domains.model.domain.scope import MODEL_ADMIN_SCOPE, MODEL_CALLER_SCOPE
from ars.domains.model.infrastructure import (
    AdmissionConfig,
    ModelAdmission,
    RateLimitDimension,
    RateLimitRule,
    SystemClock,
)
from ars.domains.model.providers import DirectModelProvider
from ars.plugin_runtime.egress_policy import EgressLimits, IsolatedHttpPool, PoolKey, PoolLimits

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TENANT_ID = "tenant-1"
CALLER_A = "caller-a"
CALLER_B = "caller-b"
HMAC_KEY = b"d07-caller-scope-key-0123456789abcdefghij"
ALL_SCOPES = frozenset({MODEL_CALLER_SCOPE, MODEL_ADMIN_SCOPE})
CALLER_SCOPES = frozenset({MODEL_CALLER_SCOPE})
BASE_URL = "https://upstream.example.test/v1"
UPSTREAM_HOST = "upstream.example.test"
SECOND_HOST = "secondary.example.test"
SECOND_BASE_URL = f"https://{SECOND_HOST}/v1"
SECRET_REF = "env:D07_UPSTREAM_KEY"
SECRET_VALUE = "sk-d07-upstream-secret-9f3a1c"
ADMIN_BASE = "/api/v1/callers/caller-a"
CHAT = f"{ADMIN_BASE}/model-chat-completions"
EMBED = f"{ADMIN_BASE}/model-embeddings"
RERANK = f"{ADMIN_BASE}/model-rerank"
OPENAI_CHAT = "/openai/v1/chat/completions"
OPENAI_EMBED = "/openai/v1/embeddings"
CHAT_CAPABILITIES = {
    "chat": True,
    "tools": True,
    "vision": False,
    "embedding": False,
    "rerank": False,
    "json_schema": False,
    "stream": False,
}
EMBED_CAPABILITIES = {**CHAT_CAPABILITIES, "chat": False, "embedding": True}
RANK_CAPABILITIES = {**CHAT_CAPABILITIES, "chat": False, "rerank": True}
KNOWN_USAGE = {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
PLAIN_USAGE = {"prompt_tokens": 2, "total_tokens": 2}


def token(
    *,
    caller_id: str = CALLER_A,
    scopes: frozenset[str] = ALL_SCOPES,
    expires_at: datetime | None = None,
) -> str:
    return encode_scope_token(
        tenant_id=TENANT_ID,
        caller_id=caller_id,
        scopes=sorted(scopes),
        expires_at=expires_at or NOW + timedelta(hours=1),
        key=HMAC_KEY,
    )


def headers(
    *,
    caller_id: str = CALLER_A,
    scopes: frozenset[str] = ALL_SCOPES,
    idempotency_key: str | None = None,
    request_id: str | None = None,
) -> dict[str, str]:
    values = {SCOPE_HEADER: token(caller_id=caller_id, scopes=scopes)}
    if idempotency_key is not None:
        values["Idempotency-Key"] = idempotency_key
    if request_id is not None:
        values["X-Request-Id"] = request_id
    return values


def bearer_headers(
    *,
    caller_id: str = CALLER_A,
    scopes: frozenset[str] = CALLER_SCOPES,
    idempotency_key: str | None = None,
) -> dict[str, str]:
    values = {"Authorization": f"Bearer {token(caller_id=caller_id, scopes=scopes)}"}
    if idempotency_key is not None:
        values["Idempotency-Key"] = idempotency_key
    return values


def chat_body(alias: object = "chat", **extra: object) -> dict[str, object]:
    return {"alias": alias, "messages": [{"role": "user", "content": "ping"}], **extra}


def openai_chat_body(model: object = "chat", **extra: object) -> dict[str, object]:
    return {"model": model, "messages": [{"role": "user", "content": "ping"}], **extra}


def embed_body(alias: str = "embed", **extra: object) -> dict[str, object]:
    return {"alias": alias, "input": "hello", **extra}


def chat_response(
    *,
    content: str = "pong",
    model: str = "upstream-chat",
    usage: dict[str, int] | None = KNOWN_USAGE,
    request_id: str | None = "req-chat-1",
    finish_reason: str = "stop",
) -> dict[str, object]:
    body: dict[str, object] = {
        "id": request_id,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
    }
    if usage is not None:
        body["usage"] = usage
    return body


def embedding_response(
    *,
    model: str = "upstream-embed",
    usage: dict[str, int] | None = PLAIN_USAGE,
    vector: list[float] | None = None,
    request_id: str | None = "req-embed-1",
) -> dict[str, object]:
    body: dict[str, object] = {
        "id": request_id,
        "model": model,
        "data": [{"index": 0, "embedding": vector or [0.25, -0.5, 1.0]}],
    }
    if usage is not None:
        body["usage"] = usage
    return body


def rerank_response(*, model: str = "upstream-rank") -> dict[str, object]:
    return {
        "id": "req-rank-1",
        "model": model,
        "results": [{"index": 1, "relevance_score": 0.9}, {"index": 0, "relevance_score": 0.1}],
        "usage": PLAIN_USAGE,
    }


def script_chat(
    server: FakeUpstream,
    response: dict[str, object] | None = None,
    *,
    status: int = 200,
    delay_seconds: float = 0.0,
    body: bytes | None = None,
) -> None:
    payload = response if response is not None else chat_response()
    server.respond_with(
        CHAT_PATH,
        ScriptedResponse(status=status, json_body=payload, body=body, delay_seconds=delay_seconds),
    )


def script_embedding(
    server: FakeUpstream, response: dict[str, object] | None = None, *, status: int = 200
) -> None:
    payload = response if response is not None else embedding_response()
    server.respond_with(EMBEDDINGS_PATH, ScriptedResponse(status=status, json_body=payload))


def script_rerank(server: FakeUpstream, response: dict[str, object] | None = None) -> None:
    server.respond_with(
        RERANK_PATH, ScriptedResponse(status=200, json_body=response or rerank_response())
    )


def admission_config(**overrides: Any) -> AdmissionConfig:
    """默认放宽并发与 token 预算、不限流，便于单独验证其他维度。"""

    values: dict[str, Any] = {
        "failure_threshold": 2,
        "cooldown_seconds": 10.0,
        "rate_limits": {},
        "caller_concurrency": 8,
        "endpoint_concurrency": 8,
        "max_waiters": 8,
        "wait_timeout_seconds": 0.5,
        "token_budget": 100_000,
        "retry_after_ms": 250,
    }
    return AdmissionConfig(**(values | overrides))


def caller_rate_limit(limit: int) -> dict[RateLimitDimension, RateLimitRule]:
    return {RateLimitDimension.CALLER: RateLimitRule(limit=limit, window_seconds=60)}


@dataclass
class ApiHarness:
    app: FastAPI
    client: TestClient
    services: ModelServices
    upstream: FakeUpstream
    pool: IsolatedHttpPool
    admission: ModelAdmission
    postgres: ModelPostgres


def build_harness(
    postgres: ModelPostgres,
    *,
    upstream: FakeUpstream | None = None,
    config: AdmissionConfig | None = None,
    timeout_seconds: float = 5.0,
    extra_upstreams: Mapping[str, FakeUpstream] | None = None,
) -> ApiHarness:
    """装配 router、服务、认证器与假上游；HMAC 密钥经 app.state 注入，不依赖环境变量。"""

    server = upstream if upstream is not None else FakeUpstream()
    if not server._thread.is_alive():
        server.start()
    ports = {
        UPSTREAM_HOST: server.port,
        **{host: item.port for host, item in (extra_upstreams or {}).items()},
    }
    limits = EgressLimits(total_timeout_seconds=timeout_seconds)
    pool = IsolatedHttpPool(PoolLimits(), client_factory=_client_factory(ports))
    provider = DirectModelProvider(pool=pool, limits=limits, resolver=LoopbackResolver())
    admission = ModelAdmission(config if config is not None else admission_config())
    services = build_services(
        ModelServiceDependencies(
            factory=postgres.app_factory,
            clock=SystemClock(),
            provider=provider,
            admission=admission,
            circuit=admission,
        )
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
        yield
        await pool.close()

    app = FastAPI(lifespan=lifespan)
    app.include_router(router)
    app.state.model_services = services
    app.state.model_caller_scope_authenticator = CallerScopeAuthenticator(
        key=HMAC_KEY, clock=lambda: NOW
    )
    client = TestClient(app)
    client.__enter__()
    return ApiHarness(app, client, services, server, pool, admission, postgres)


async def close_harness(harness: ApiHarness) -> None:
    """退出 TestClient 上下文：lifespan 在其事件循环内关闭连接池，再停止假上游。"""

    harness.client.__exit__(None, None, None)
    harness.upstream.stop()


def _client_factory(ports: Mapping[str, int]) -> Any:
    def client_factory(key: PoolKey, limits: PoolLimits) -> httpx.AsyncClient:
        del limits
        return httpx.AsyncClient(
            transport=LoopbackTransport(ports[key.host]), trust_env=False, follow_redirects=False
        )

    return client_factory


@pytest.fixture
def harness(
    clean_model: None,
    model_postgres: ModelPostgres,
    background: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> ApiHarness:
    monkeypatch.setenv("D07_UPSTREAM_KEY", SECRET_VALUE)
    monkeypatch.setenv("D07_SECOND_KEY", SECRET_VALUE)
    harness = build_harness(model_postgres)
    background.add(lambda: close_harness(harness))
    return harness


@dataclass(frozen=True, slots=True)
class Actor:
    """一个 caller 的管理员身份：令牌头与该 caller 的原生路径前缀。"""

    caller_id: str = CALLER_A
    scopes: frozenset[str] = ALL_SCOPES

    @property
    def headers(self) -> dict[str, str]:
        return headers(caller_id=self.caller_id, scopes=self.scopes)

    @property
    def base(self) -> str:
        return f"/api/v1/callers/{self.caller_id}"


ADMIN = Actor()


@dataclass(frozen=True, slots=True)
class EndpointSpec:
    endpoint_id: str
    model_id: str
    provider_model_id: str
    base_url: str = BASE_URL
    secret_ref: str = SECRET_REF


@dataclass(frozen=True, slots=True)
class AliasSpec:
    """一条已发布 alias：模型、唯一候选端点、能力与输出上限。"""

    alias: str = "chat"
    model_id: str = "m-chat"
    endpoint_id: str = "e-chat"
    provider_model_id: str = "upstream-chat"
    capabilities: Mapping[str, bool] = field(default_factory=lambda: dict(CHAT_CAPABILITIES))
    max_output_tokens: int = 512
    base_url: str = BASE_URL
    secret_ref: str = SECRET_REF
    allow_failover: bool = True


def register_model(
    client: TestClient,
    actor: Actor,
    *,
    model_id: str,
    capabilities: Mapping[str, bool] = CHAT_CAPABILITIES,
    max_output_tokens: int = 512,
) -> httpx.Response:
    return client.post(
        f"{actor.base}/models",
        headers={**actor.headers, "Idempotency-Key": f"model-{model_id}"},
        json={
            "model_id": model_id,
            "display_name": f"Model {model_id}",
            "capabilities": dict(capabilities),
            "max_context_tokens": 4096,
            "max_output_tokens": max_output_tokens,
        },
    )


def register_endpoint(client: TestClient, actor: Actor, spec: EndpointSpec) -> httpx.Response:
    return client.post(
        f"{actor.base}/model-endpoints",
        headers={**actor.headers, "Idempotency-Key": f"endpoint-{spec.endpoint_id}"},
        json={
            "endpoint_id": spec.endpoint_id,
            "model_id": spec.model_id,
            "provider_model_id": spec.provider_model_id,
            "base_url": spec.base_url,
            "secret_ref": spec.secret_ref,
            "data_region": "us",
        },
    )


@dataclass(frozen=True, slots=True)
class RouteSpec:
    alias: str
    model_id: str
    candidates: tuple[tuple[str, int], ...]
    allow_failover: bool = True


def publish_route(
    client: TestClient, actor: Actor, spec: RouteSpec, *, key: str | None = None
) -> httpx.Response:
    return client.post(
        f"{actor.base}/models/{spec.alias}/route-revisions",
        headers={**actor.headers, "Idempotency-Key": key or f"route-{spec.alias}-{uuid4().hex}"},
        json={
            "model_id": spec.model_id,
            "candidates": [
                {"endpoint_id": endpoint_id, "weight": weight}
                for endpoint_id, weight in spec.candidates
            ],
            "policy": {"allow_failover": spec.allow_failover, "data_region": "us"},
        },
    )


def publish_chat(client: TestClient, actor: Actor, spec: AliasSpec | None = None) -> None:
    """注册模型与端点并发布唯一候选的 route revision 1（管理员令牌）。"""

    chosen = spec if spec is not None else AliasSpec()
    auth = actor
    created = HTTPStatus.CREATED
    assert (
        register_model(
            client,
            auth,
            model_id=chosen.model_id,
            capabilities=chosen.capabilities,
            max_output_tokens=chosen.max_output_tokens,
        ).status_code
        == created
    )
    endpoint = EndpointSpec(
        endpoint_id=chosen.endpoint_id,
        model_id=chosen.model_id,
        provider_model_id=chosen.provider_model_id,
        base_url=chosen.base_url,
        secret_ref=chosen.secret_ref,
    )
    assert register_endpoint(client, auth, endpoint).status_code == created
    route = RouteSpec(
        alias=chosen.alias,
        model_id=chosen.model_id,
        candidates=((chosen.endpoint_id, 1),),
        allow_failover=chosen.allow_failover,
    )
    assert publish_route(client, auth, route).status_code == created


def read_events(postgres: ModelPostgres, caller_id: str = CALLER_A) -> list[dict[str, Any]]:
    async def query() -> list[dict[str, Any]]:
        async with postgres.admin_engine.connect() as connection:
            rows = await connection.execute(
                text(
                    "SELECT event_type, aggregate_id, aggregate_seq, payload_json "
                    "FROM model.model_events WHERE caller_id = :caller_id "
                    "ORDER BY aggregate_id, aggregate_seq"
                ),
                {"caller_id": caller_id},
            )
        return [
            {"event_type": row[0], "aggregate_id": row[1], "seq": row[2], "payload": _json(row[3])}
            for row in rows
        ]

    return asyncio.run(query())


def count_rows(postgres: ModelPostgres, table: str) -> int:
    async def query() -> int:
        async with postgres.admin_engine.connect() as connection:
            value = await connection.scalar(text(f"SELECT count(*) FROM model.{table}"))
        return int(value or 0)

    return asyncio.run(query())


def _json(value: object) -> object:
    return json.loads(value) if isinstance(value, str) else value
