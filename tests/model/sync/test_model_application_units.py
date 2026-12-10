"""应用层单元：命令校验、request hash、视图、路由过滤与 provider 错误映射。

本文件同时托管应用层测试共用的替身：可控时钟、按端点脚本化的假 provider、JSON 渲染器与服务组装。
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import FrozenInstanceError, dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from model.sync.runtime import ModelPostgres
from sqlalchemy import text

from ars.domains.model.api.auth import ModelPrincipal
from ars.domains.model.application import (
    ApplicationModelServices,
    ChatCompletion,
    Embedding,
    ExecutionMode,
    PublishRoute,
    RegisterEndpoint,
    RegisterModel,
    Rerank,
    ServiceOptions,
)
from ars.domains.model.application.commands import capabilities_mapping
from ars.domains.model.application.execution import (
    UpstreamUnreachable,
    chat_plan,
    map_provider_error,
    rerank_plan,
)
from ars.domains.model.application.idempotency import IdempotencyIdentity, request_hash
from ars.domains.model.application.records import Attempt, succeed_chat
from ars.domains.model.application.route import (
    ResolvedRoute,
    RouteRequirements,
    RouteSnapshot,
    UnsupportedProfile,
    capability_supported,
    check_completion_tokens,
    filter_endpoints,
    load_snapshot,
    profile_filter,
    published_snapshots,
    requirements,
)
from ars.domains.model.application.services import (
    InvocationResult,
    InvocationService,
    RegistryResult,
    RegistryService,
)
from ars.domains.model.application.views import (
    capabilities_view,
    endpoint_view,
    model_list,
    model_view,
    openai_models_view,
    route_revision_view,
)
from ars.domains.model.domain.errors import (
    ExecutionModeUnsupported,
    IdempotencyKeyRequired,
    InvalidRequest,
    InvalidUpstreamResponse,
    ModelError,
    ModelUnavailable,
    RouteUnavailable,
    UsageUnavailable,
)
from ars.domains.model.domain.models import (
    FinishReason,
    InvocationStatus,
    ModelAlias,
    ModelCapabilities,
    ModelEndpoint,
    ModelInvocation,
    RouteCandidate,
    RoutePolicy,
    RouteRevision,
    StoredResponse,
    Usage,
)
from ars.domains.model.domain.scope import MODEL_ADMIN_SCOPE, MODEL_CALLER_SCOPE, CallerScope
from ars.domains.model.infrastructure import (
    AdmissionConfig,
    InMemoryModelUnitOfWork,
    ModelAdmission,
    PostgresModelUnitOfWork,
    RateLimitDimension,
    RateLimitRule,
)
from ars.domains.model.ports import Clock, RenderedResponse, UnitOfWork
from ars.domains.model.providers.spi import (
    ChatMessage,
    ChatRequest,
    ChatResult,
    EmbeddingRequest,
    EmbeddingResult,
    EncodingFormat,
    EndpointBinding,
    ProviderContext,
    ProviderError,
    ProviderErrorCode,
    RerankRequest,
    RerankResult,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
CALLER_A = CallerScope(tenant_id="tenant-1", caller_id="caller-a")
CALLER_B = CallerScope(tenant_id="tenant-1", caller_id="caller-b")
DIGEST_A = "sha256:" + "a" * 64
ADMIN = frozenset({MODEL_CALLER_SCOPE, MODEL_ADMIN_SCOPE})
CALLER_ONLY = frozenset({MODEL_CALLER_SCOPE})
BASE_URL = "https://upstream.example.test/v1"
SECRET_REF = "env:UPSTREAM_KEY"
KNOWN = Usage(prompt_tokens=3, completion_tokens=5, total_tokens=8)
CHAT_RESULT = ChatResult(
    content="hello",
    finish_reason="stop",
    usage=KNOWN,
    provider_request_id="req-1",
    provider_model="upstream-chat",
)
EMBEDDING_RESULT = EmbeddingResult(
    vectors=((0.1, 0.2), (0.3, 0.4)),
    usage=KNOWN,
    provider_request_id="req-2",
    provider_model="upstream-embed",
)
RERANK_RESULT = RerankResult(
    results=((1, 0.9), (0, 0.1)),
    usage=KNOWN,
    provider_request_id="req-3",
    provider_model="upstream-rank",
)
Result = ChatResult | EmbeddingResult | RerankResult


class TickingClock:
    """now 与 monotonic 可分别推进，供租约、保留期、时延与熔断冷却测试使用。"""

    def __init__(self) -> None:
        self.moment = NOW
        self.elapsed = 0.0

    def now(self) -> datetime:
        return self.moment

    def monotonic(self) -> float:
        return self.elapsed

    def advance(self, seconds: float) -> None:
        """墙上时钟与单调时钟同步推进。"""

        self.moment += timedelta(seconds=seconds)
        self.elapsed += seconds

    def tick(self, seconds: float = 0.5) -> None:
        """只推进单调时钟，模拟 provider 调用耗时。"""

        self.elapsed += seconds


def principal(
    caller: CallerScope = CALLER_A, scopes: frozenset[str] = ADMIN, digest: str = DIGEST_A
) -> ModelPrincipal:
    return ModelPrincipal(caller=caller, scopes=scopes, principal_digest=digest)


def capabilities(**overrides: bool) -> ModelCapabilities:
    values: dict[str, bool] = {
        "chat": True,
        "tools": True,
        "vision": False,
        "embedding": False,
        "rerank": False,
        "json_schema": True,
        "stream": False,
    }
    return ModelCapabilities(**(values | overrides))


MAX_OUTPUT_TOKENS = 512
REQUESTED_TOKENS = 10
LATENCY_MS = 7
UPSTREAM_FAILED_STATUS = 502


def register_model(
    model_id: str = "m1", *, max_output_tokens: int = MAX_OUTPUT_TOKENS, **caps: bool
) -> RegisterModel:
    return RegisterModel(
        model_id=model_id,
        display_name=f"Model {model_id}",
        capabilities=capabilities(**caps),
        max_context_tokens=4096,
        max_output_tokens=max_output_tokens,
    )


def register_endpoint(endpoint_id: str = "e1", model_id: str = "m1") -> RegisterEndpoint:
    return RegisterEndpoint(
        endpoint_id=endpoint_id,
        model_id=model_id,
        provider_model_id=f"upstream-{endpoint_id}",
        base_url=BASE_URL,
        secret_ref=SECRET_REF,
        data_region="us",
    )


def publish_route(
    model_id: str = "m1",
    *endpoint_ids: str,
    allow_failover: bool = True,
    data_region: str = "us",
) -> PublishRoute:
    return PublishRoute(
        model_id=model_id,
        candidates=tuple(RouteCandidate(endpoint_id=item, weight=1) for item in endpoint_ids),
        policy=RoutePolicy(allow_failover=allow_failover, data_region=data_region),
    )


def chat_command(alias: str = "chat", **overrides: Any) -> ChatCompletion:
    values: dict[str, Any] = {
        "alias": alias,
        "execution_mode": ExecutionMode.SYNC,
        "messages": (ChatMessage(role="user", content="hi"),),
        "max_completion_tokens": None,
        "temperature": None,
        "top_p": None,
        "frequency_penalty": None,
        "presence_penalty": None,
        "stop": None,
        "user": None,
    }
    return ChatCompletion(**(values | overrides))


def embedding_command(alias: str = "embed", **overrides: Any) -> Embedding:
    values: dict[str, Any] = {
        "alias": alias,
        "execution_mode": ExecutionMode.SYNC,
        "input": ("hello",),
        "dimensions": None,
        "encoding_format": "float",
        "user": None,
    }
    return Embedding(**(values | overrides))


def rerank_command(alias: str = "rank", **overrides: Any) -> Rerank:
    values: dict[str, Any] = {
        "alias": alias,
        "execution_mode": ExecutionMode.SYNC,
        "query": "query",
        "documents": ("a", "b"),
        "top_n": None,
        "user": None,
    }
    return Rerank(**(values | overrides))


class FakeProvider:
    """按端点脚本化结果或 ProviderError，并记录实际触达的端点顺序与上下文。"""

    provider_id = "fake-model"
    protocol_version = "1.0.0"

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.scripts: dict[str, Result | Exception] = {}
        self.contexts: list[ProviderContext] = []
        self.requests: list[ChatRequest | EmbeddingRequest | RerankRequest] = []
        self.bindings: list[EndpointBinding] = []
        self.on_call: Callable[[], None] | None = None

    async def invoke_chat(
        self,
        *,
        binding: EndpointBinding,
        request: ChatRequest,
        context: ProviderContext,
    ) -> ChatResult:
        return self._respond(binding, request, context, CHAT_RESULT)

    async def embed(
        self,
        *,
        binding: EndpointBinding,
        request: EmbeddingRequest,
        context: ProviderContext,
    ) -> EmbeddingResult:
        return self._respond(binding, request, context, EMBEDDING_RESULT)

    async def rerank(
        self,
        *,
        binding: EndpointBinding,
        request: RerankRequest,
        context: ProviderContext,
    ) -> RerankResult:
        return self._respond(binding, request, context, RERANK_RESULT)

    def _respond[R: Result](
        self,
        binding: EndpointBinding,
        request: ChatRequest | EmbeddingRequest | RerankRequest,
        context: ProviderContext,
        default: R,
    ) -> R:
        self.calls.append(binding.endpoint_id)
        self.bindings.append(binding)
        self.requests.append(request)
        self.contexts.append(context)
        if self.on_call is not None:
            self.on_call()
        scripted = self.scripts.get(binding.endpoint_id, default)
        if isinstance(scripted, Exception):
            raise scripted
        return cast(R, scripted)


class JsonRenderer:
    """把结果渲染为 JSON 字节；可模拟 OpenAI Embeddings 对未知 usage 的拒绝。"""

    def __init__(self, *, reject_unknown_usage: bool = False) -> None:
        self.reject_unknown_usage = reject_unknown_usage
        self.rendered: list[str] = []

    def render_chat(self, invocation: ModelInvocation, result: ChatResult) -> RenderedResponse:
        return self._ok(
            {
                "invocation_id": str(invocation.invocation_id),
                "model": result.provider_model,
                "route_revision": invocation.route_revision,
                "provider_request_id": result.provider_request_id,
                "content": result.content,
                "finish_reason": invocation.finish_reason.value
                if invocation.finish_reason is not None
                else None,
                "usage": result.usage.total_tokens,
                "usage_known": result.usage.known,
            }
        )

    def render_embeddings(
        self,
        invocation: ModelInvocation,
        result: EmbeddingResult,
        *,
        encoding_format: EncodingFormat,
    ) -> RenderedResponse:
        if self.reject_unknown_usage and not result.usage.known:
            raise UsageUnavailable()
        return self._ok(
            {
                "invocation_id": str(invocation.invocation_id),
                "model": result.provider_model,
                "encoding_format": encoding_format,
                "vectors": [list(vector) for vector in result.vectors],
                "usage_known": result.usage.known,
            }
        )

    def render_rerank(self, invocation: ModelInvocation, result: RerankResult) -> RenderedResponse:
        return self._ok(
            {
                "invocation_id": str(invocation.invocation_id),
                "model": result.provider_model,
                "results": [list(item) for item in result.results],
            }
        )

    def render_error(self, error: ModelError) -> RenderedResponse:
        body: dict[str, object] = {"code": error.code, "retryable": error.retryable}
        headers = {"content-type": "application/json"}
        if error.retry_after_ms is not None:
            body["retry_after_ms"] = error.retry_after_ms
            headers["retry-after"] = str(max(1, error.retry_after_ms // 1000))
        return RenderedResponse(
            status_code=error.status_code, body=json.dumps(body).encode(), headers=headers
        )

    def _ok(self, body: Mapping[str, object]) -> RenderedResponse:
        self.rendered.append(str(body["invocation_id"]))
        return RenderedResponse(
            status_code=200,
            body=json.dumps(body).encode(),
            headers={"content-type": "application/json"},
        )


def admission_config(**overrides: Any) -> AdmissionConfig:
    values: dict[str, Any] = {
        "failure_threshold": 2,
        "cooldown_seconds": 10.0,
        "rate_limits": {},
        "caller_concurrency": 4,
        "endpoint_concurrency": 4,
        "max_waiters": 0,
        "wait_timeout_seconds": 0.05,
        "token_budget": 10_000,
        "retry_after_ms": 250,
    }
    return AdmissionConfig(**(values | overrides))


def caller_rate_limit(limit: int) -> dict[RateLimitDimension, RateLimitRule]:
    return {RateLimitDimension.CALLER: RateLimitRule(limit=limit, window_seconds=60)}


@dataclass
class Harness:
    """内存工作单元 + 真实 admission + 假 provider 的应用层装配。"""

    clock: TickingClock
    uow: InMemoryModelUnitOfWork
    provider: FakeProvider
    renderer: JsonRenderer
    services: ApplicationModelServices

    @property
    def registry(self) -> RegistryService:
        return self.services.registry

    @property
    def invocations(self) -> InvocationService:
        return self.services.invocations

    async def publish(self, *args: Any, **kwargs: Any) -> None:
        await publish(self.registry, *args, **kwargs)

    def events(self) -> list[tuple[str, str, int, Mapping[str, object]]]:
        """已提交事件：(event_type, aggregate_id, aggregate_seq, payload)。"""

        return [
            (draft.event_type, draft.aggregate.aggregate_id, seq, draft.payload)
            for draft, seq in self.uow.events()
        ]

    def invocations_of(self, operation: str) -> list[ModelInvocation]:
        return [
            item for item in self.uow._state.invocations.values() if item.operation == operation
        ]

    def idempotency_records(self) -> list[StoredResponse]:
        return list(self.uow._state.idempotency.values())


async def publish(
    registry: RegistryService,
    alias: str = "chat",
    *endpoint_ids: str,
    model_id: str = "m1",
    caller: CallerScope = CALLER_A,
    **options: Any,
) -> None:
    """经真实 RegistryService 发布 alias；options 含故障转移、输出上限与能力开关。"""

    allow_failover: bool = options.pop("allow_failover", True)
    max_output_tokens: int = options.pop("max_output_tokens", MAX_OUTPUT_TOKENS)
    caps: dict[str, bool] = {key: cast(bool, value) for key, value in options.items()}
    admin = principal(caller)
    key = f"setup-{alias}-{model_id}-{len(endpoint_ids)}-{caller.caller_id}"
    await registry.register_model(
        admin,
        command=register_model(model_id, max_output_tokens=max_output_tokens, **caps),
        idempotency_key=f"{key}-model",
    )
    for endpoint_id in endpoint_ids:
        await registry.register_endpoint(
            admin,
            command=register_endpoint(endpoint_id, model_id),
            idempotency_key=f"{key}-{endpoint_id}",
        )
    await registry.publish_route(
        admin,
        alias=alias,
        command=publish_route(model_id, *endpoint_ids, allow_failover=allow_failover),
        idempotency_key=f"{key}-route",
    )


def harness(**config: Any) -> Harness:
    clock = TickingClock()
    uow = InMemoryModelUnitOfWork(clock=clock)
    provider = FakeProvider()
    renderer = JsonRenderer()
    admission = ModelAdmission(admission_config(**config), clock=clock)
    services = ApplicationModelServices(
        uow=uow,
        clock=clock,
        provider=provider,
        admission=admission,
        circuit=admission,
        options=ServiceOptions(),
    )
    return Harness(clock, uow, provider, renderer, services)


def provider_error(code: ProviderErrorCode, *, sent: bool, unknown: bool = False) -> ProviderError:
    return ProviderError(code, sent=sent, outcome_unknown=unknown)


def route_fixture(*endpoint_ids: str, **caps: bool) -> ResolvedRoute:
    revision = RouteRevision(
        alias="chat",
        revision=1,
        model_id="m1",
        candidates=tuple(RouteCandidate(endpoint_id=item, weight=1) for item in endpoint_ids),
        policy=RoutePolicy(allow_failover=True, data_region="us"),
        published_at=NOW,
    )
    endpoints = tuple(replace(register_endpoint(item).to_endpoint()) for item in endpoint_ids)
    return ResolvedRoute(
        snapshot=RouteSnapshot(revision=revision, model=register_model("m1", **caps).to_model()),
        endpoints=endpoints,
    )


def attempt_fixture() -> Attempt:
    route = route_fixture("e1")
    return Attempt(route=route, endpoint=route.endpoints[0], latency_ms=7, completed_at=NOW)


def prepared_fixture() -> ModelInvocation:
    return ModelInvocation(
        invocation_id=UUID("12345678-1234-5678-1234-567812345678"),
        operation="model.chat_completions",
        request_hash=DIGEST_A,
        alias="chat",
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


# ---- 命令与 hash ----


@pytest.mark.parametrize(
    "build",
    [
        lambda: chat_command(execution_mode=ExecutionMode.ASYNC),
        lambda: embedding_command(execution_mode=ExecutionMode.ASYNC),
        lambda: rerank_command(execution_mode=ExecutionMode.ASYNC),
    ],
    ids=["chat", "embedding", "rerank"],
)
def test_async_execution_mode_is_rejected_at_construction(
    build: Callable[[], object],
) -> None:
    with pytest.raises(ExecutionModeUnsupported):
        build()


def test_unknown_execution_mode_is_invalid_request() -> None:
    with pytest.raises(InvalidRequest):
        chat_command(execution_mode="later")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [
        {"messages": ()},
        {"messages": (ChatMessage(role="tool", content="x"),)},
        {"messages": (ChatMessage(role="user", content="  "),)},
        {"messages": (ChatMessage(role="user", content="a\x00b"),)},
        {"max_completion_tokens": 0},
        {"max_completion_tokens": True},
        {"temperature": 2.5},
        {"top_p": -0.1},
        {"frequency_penalty": -3.0},
        {"presence_penalty": 3.0},
        {"stop": ()},
        {"stop": ("a",) * 5},
        {"stop": (" ",)},
        {"user": "u" * 256},
        {"user": "a\x00b"},
    ],
    ids=str,
)
def test_chat_command_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(InvalidRequest):
        chat_command(**overrides)


def test_chat_command_accepts_surrounding_whitespace_in_content() -> None:
    command = chat_command(messages=(ChatMessage(role="user", content="  hi  "),))
    assert command.messages[0].content == "  hi  "


@pytest.mark.parametrize(
    "overrides",
    [
        {"input": ()},
        {"input": ("",)},
        {"input": ("a",) * 2049},
        {"dimensions": 0},
        {"encoding_format": "hex"},
    ],
    ids=str,
)
def test_embedding_command_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(InvalidRequest):
        embedding_command(**overrides)


@pytest.mark.parametrize(
    "overrides",
    [{"query": ""}, {"documents": ()}, {"documents": ("a", "")}, {"top_n": 0}, {"top_n": 3}],
    ids=str,
)
def test_rerank_command_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(InvalidRequest):
        rerank_command(**overrides)


def test_registry_commands_validate_domain_invariants() -> None:
    policy = RoutePolicy(allow_failover=True, data_region="us")
    with pytest.raises(InvalidRequest):
        register_model(max_output_tokens=0)
    with pytest.raises(InvalidRequest):
        RegisterEndpoint(
            endpoint_id="e1",
            model_id="m1",
            provider_model_id="u",
            base_url="http://upstream.example.test/v1",
            secret_ref=SECRET_REF,
            data_region="us",
        )
    with pytest.raises(InvalidRequest):
        PublishRoute(model_id="m1", candidates=(), policy=policy)
    with pytest.raises(InvalidRequest):
        PublishRoute(model_id="m1", candidates=cast(Any, ("e1",)), policy=policy)
    with pytest.raises(InvalidRequest):
        PublishRoute(
            model_id="m1",
            candidates=(RouteCandidate(endpoint_id="e1", weight=1),),
            policy=cast(Any, "allow"),
        )


def test_command_request_mappings_keep_none_as_null() -> None:
    mapping = chat_command(stop=("END",)).request_mapping()
    assert mapping["max_completion_tokens"] is None
    assert mapping["stop"] == ["END"]
    assert mapping["execution_mode"] == "sync"
    assert register_model().request_mapping()["capabilities"] == capabilities_mapping(
        capabilities()
    )
    assert register_endpoint().request_mapping()["base_url"] == BASE_URL
    assert publish_route("m1", "e1").request_mapping()["policy"] == {
        "allow_failover": True,
        "data_region": "us",
    }


def test_request_hash_distinguishes_profiles_and_omitted_vs_null() -> None:
    native = request_hash("model.chat_completions", {"a": 1})
    openai = request_hash("openai:chat_completions", {"a": 1})
    assert native != openai
    assert request_hash("openai:embeddings", {"a": 1}) != openai
    assert request_hash("openai:embeddings", {"a": 1}) != request_hash(
        "openai:embeddings", {"a": 1, "b": None}
    )
    assert request_hash("model.rerank", {"a": 1}) == request_hash("model.rerank", {"a": 1})


def test_idempotency_identity_validates_key() -> None:
    with pytest.raises(IdempotencyKeyRequired):
        IdempotencyIdentity.create(
            operation="model.chat_completions",
            idempotency_key=cast(Any, None),
            request={},
            principal_digest=DIGEST_A,
        )
    with pytest.raises(InvalidRequest):
        IdempotencyIdentity.create(
            operation="model.chat_completions",
            idempotency_key="bad key",
            request={},
            principal_digest=DIGEST_A,
        )
    identity = IdempotencyIdentity.create(
        operation="model.chat_completions",
        idempotency_key="k1",
        request={"a": 1},
        principal_digest=DIGEST_A,
    )
    assert identity.request_hash == request_hash("model.chat_completions", {"a": 1})
    assert identity.in_progress(expires_at=NOW).state.value == "in_progress"


# ---- 视图 ----


def test_views_hide_endpoint_details_and_created_at() -> None:
    view = model_view(register_model().to_model())
    assert "created_at" not in view
    shown_capabilities = view["capabilities"]
    assert isinstance(shown_capabilities, dict) and shown_capabilities["chat"] is True
    shown = endpoint_view(register_endpoint().to_endpoint())
    assert set(shown) == {
        "endpoint_id",
        "model_id",
        "provider_id",
        "provider_model_id",
        "data_region",
    }
    assert BASE_URL not in json.dumps(shown)
    assert SECRET_REF not in json.dumps(shown)


def test_route_and_capabilities_views() -> None:
    revision = route_fixture("e1").snapshot.revision
    view = route_revision_view(revision)
    assert view["published_at"] == "2026-12-05T12:00:00Z"
    assert view["candidates"] == [{"endpoint_id": "e1", "weight": 1}]
    listed = model_list([("chat", revision, capabilities())])
    assert listed["object"] == "list"
    data = listed["data"]
    assert isinstance(data, list) and data[0]["route_revision"] == 1
    caps = capabilities_view(alias="chat", revision=1, model=register_model().to_model())
    assert caps["profiles"] == ["chat_completions"]
    assert caps["execution_modes"] == ["sync"]
    assert caps["stream"] is False and caps["responses"] is False and caps["batches"] is False
    both = capabilities_view(alias="x", revision=1, model=register_model(embedding=True).to_model())
    assert both["profiles"] == ["chat_completions", "embeddings"]
    models = openai_models_view([("chat", NOW)])
    assert models["data"] == [
        {"id": "chat", "object": "model", "created": int(NOW.timestamp()), "owned_by": "ars"}
    ]


# ---- 路由与错误映射 ----


def test_capability_requirements_and_profile_filter() -> None:
    def wanted(**flags: bool) -> RouteRequirements:
        defaults: dict[str, bool] = {"tools": False, "json_schema": False, "vision": False}
        return RouteRequirements(capability="chat", data_region=None, **(defaults | flags))

    chat = requirements("chat")
    assert capability_supported(capabilities(), chat)
    assert not capability_supported(capabilities(chat=False), chat)
    assert not capability_supported(capabilities(tools=False), wanted(tools=True))
    assert not capability_supported(capabilities(json_schema=False), wanted(json_schema=True))
    assert not capability_supported(capabilities(vision=False), wanted(vision=True))
    assert capability_supported(capabilities(vision=True), wanted(vision=True))
    assert capability_supported(capabilities(embedding=True), requirements("embedding"))
    assert profile_filter(None)(capabilities(chat=False, embedding=True))
    assert not profile_filter("chat_completions")(capabilities(chat=False))
    assert profile_filter("embeddings")(capabilities(embedding=True))
    with pytest.raises(UnsupportedProfile) as rejected:
        profile_filter("responses")
    assert rejected.value.code == "unsupported_profile"
    with pytest.raises(ValueError):
        RouteRequirements(
            capability="responses", tools=False, json_schema=False, vision=False, data_region=None
        )
    with pytest.raises(InvalidRequest):
        check_completion_tokens(MAX_OUTPUT_TOKENS + 1, register_model().to_model())
    check_completion_tokens(MAX_OUTPUT_TOKENS, register_model().to_model())
    check_completion_tokens(None, register_model().to_model())


_UNREACHABLE = frozenset(
    {
        ProviderErrorCode.TIMEOUT,
        ProviderErrorCode.TRANSPORT_FAILURE,
        ProviderErrorCode.REQUEST_TOO_LARGE,
    }
)


@pytest.mark.parametrize(
    ("code", "sent", "unknown", "expected"),
    [
        (ProviderErrorCode.SECRET_REFLECTION, True, False, "invalid_upstream_response"),
        (ProviderErrorCode.TIMEOUT, True, True, "outcome_unknown"),
        (ProviderErrorCode.TRANSPORT_FAILURE, True, False, "outcome_unknown"),
        (ProviderErrorCode.INVALID_RESPONSE, True, False, "invalid_upstream_response"),
        (ProviderErrorCode.RESPONSE_TOO_LARGE, True, False, "invalid_upstream_response"),
        (ProviderErrorCode.UPSTREAM_STATUS, True, False, "upstream_failed"),
        (ProviderErrorCode.REQUEST_TOO_LARGE, True, False, "upstream_failed"),
        (ProviderErrorCode.POLICY_DENIED, False, False, "invalid_config"),
        (ProviderErrorCode.INVALID_CONFIG, False, False, "invalid_config"),
        (ProviderErrorCode.SECRET_UNAVAILABLE, False, False, "invalid_config"),
        (ProviderErrorCode.TIMEOUT, False, False, "upstream_failed"),
        (ProviderErrorCode.TRANSPORT_FAILURE, False, False, "upstream_failed"),
        (ProviderErrorCode.REQUEST_TOO_LARGE, False, False, "upstream_failed"),
    ],
)
def test_provider_error_mapping(
    code: ProviderErrorCode, sent: bool, unknown: bool, expected: str
) -> None:
    mapped = map_provider_error(provider_error(code, sent=sent, unknown=unknown))
    assert mapped.code == expected
    assert mapped.retryable is (not sent and code in _UNREACHABLE)


def test_unreachable_upstream_is_retryable() -> None:
    assert UpstreamUnreachable().retryable is True
    assert UpstreamUnreachable().code == "upstream_failed"
    assert UpstreamUnreachable().status_code == UPSTREAM_FAILED_STATUS


def test_succeed_chat_validates_finish_reason() -> None:
    attempt = attempt_fixture()
    done = succeed_chat(prepared_fixture(), CHAT_RESULT, attempt)
    assert done.status is InvocationStatus.SUCCEEDED
    assert done.finish_reason is FinishReason.STOP
    assert done.endpoint_id == "e1" and done.route_revision == 1
    assert done.usage == KNOWN and done.latency_ms == LATENCY_MS
    with pytest.raises(InvalidUpstreamResponse):
        succeed_chat(
            prepared_fixture(),
            ChatResult(
                content="x",
                finish_reason="tool_calls",
                usage=KNOWN,
                provider_request_id="req",
                provider_model="upstream",
            ),
            attempt,
        )


def test_result_types_are_frozen_value_objects() -> None:
    registry = RegistryResult(status_code=201, body={"a": 1}, replayed=False)
    invocation = InvocationResult(status_code=200, body=b"{}", headers={}, replayed=True)
    assert registry.body == {"a": 1} and invocation.replayed is True
    with pytest.raises(FrozenInstanceError):
        registry.__setattr__("replayed", True)


def test_chat_and_rerank_plans_bind_provider_and_renderer() -> None:
    provider = FakeProvider()
    renderer = JsonRenderer()
    plan = chat_plan(
        chat_command(max_completion_tokens=REQUESTED_TOKENS), provider=provider, renderer=renderer
    )
    assert plan.max_tokens(register_model().to_model()) == REQUESTED_TOKENS
    assert (
        chat_plan(chat_command(), provider=provider, renderer=renderer).max_tokens(
            register_model().to_model()
        )
        == MAX_OUTPUT_TOKENS
    )
    assert plan.alias == "chat"
    rerank = rerank_plan(rerank_command(), provider=provider, renderer=renderer)
    assert rerank.requirements.capability == "rerank"
    rerank.validate(register_model().to_model())


def test_service_options_require_positive_durations() -> None:
    with pytest.raises(ValueError):
        ServiceOptions(in_progress_lease=timedelta(0))


def test_ticking_clock_helpers() -> None:
    clock = TickingClock()
    clock.advance(1)
    clock.tick(2)
    assert (clock.now() - NOW).total_seconds() == 1
    assert clock.monotonic() == 1 + 2


def test_clock_protocol_is_satisfied_by_ticking_clock() -> None:
    clock: Clock = TickingClock()
    assert clock.now() == NOW


# ---- 两种后端的统一装配：内存工作单元与真实 PostgreSQL 共用同一组应用层检查 ----


@dataclass
class Rig:
    uow: UnitOfWork
    clock: TickingClock
    provider: FakeProvider
    renderer: JsonRenderer
    services: ApplicationModelServices
    count: Callable[[str], Awaitable[int]]
    events: Callable[[], Awaitable[list[tuple[str, str, int, dict[str, object]]]]]
    idempotency: Callable[[], Awaitable[list[tuple[str, str, str, int | None, bytes]]]]
    invocation_rows: Callable[[], Awaitable[list[dict[str, object]]]]

    @property
    def registry(self) -> RegistryService:
        return self.services.registry

    @property
    def invocations(self) -> InvocationService:
        return self.services.invocations

    async def publish(self, *args: Any, **kwargs: Any) -> None:
        await publish(self.registry, *args, **kwargs)


async def memory_rig(**config: Any) -> Rig:
    harness_ = harness(**config)
    state = harness_.uow._state

    async def count(table: str) -> int:
        return len(getattr(state, _MEMORY_TABLES[table]))

    async def events() -> list[tuple[str, str, int, dict[str, object]]]:
        return [
            (kind, aggregate, seq, dict(payload))
            for kind, aggregate, seq, payload in harness_.events()
        ]

    async def idempotency() -> list[tuple[str, str, str, int | None, bytes]]:
        return [
            (
                item.operation,
                item.idempotency_key,
                item.state.value,
                item.http_status,
                item.response_body,
            )
            for item in state.idempotency.values()
        ]

    async def invocation_rows() -> list[dict[str, object]]:
        return [invocation_row(item) for item in state.invocations.values()]

    return Rig(
        uow=harness_.uow,
        clock=harness_.clock,
        provider=harness_.provider,
        renderer=harness_.renderer,
        services=harness_.services,
        count=count,
        events=events,
        idempotency=idempotency,
        invocation_rows=invocation_rows,
    )


class SteppingClock(TickingClock):
    """PostgreSQL 用：锚定数据库当前时间（存储层用 clock_timestamp 写 created_at），
    每次读墙上时钟推进 1ms，使 created_at 排序确定且租约/保留期晚于 created_at。"""

    def __init__(self) -> None:
        super().__init__()
        self.moment = datetime.now(UTC)

    def now(self) -> datetime:
        self.advance(0.001)
        return self.moment


def postgres_rig(postgres: ModelPostgres, **config: Any) -> Rig:
    clock = SteppingClock()
    provider = FakeProvider()
    renderer = JsonRenderer()
    admission = ModelAdmission(admission_config(**config), clock=clock)
    services = ApplicationModelServices(
        uow=PostgresModelUnitOfWork(postgres.app_factory),
        clock=clock,
        provider=provider,
        admission=admission,
        circuit=admission,
        options=ServiceOptions(),
    )

    async def run(statement: str) -> list[Any]:
        async with postgres.admin_factory() as session:
            return list((await session.execute(text(statement))).all())

    async def count(table: str) -> int:
        rows = await run(f"SELECT count(*) FROM model.{table}")
        return int(rows[0][0])

    async def events() -> list[tuple[str, str, int, dict[str, object]]]:
        rows = await run(
            "SELECT event_type, aggregate_id, aggregate_seq, payload_json "
            "FROM model.model_events ORDER BY aggregate_id, aggregate_seq"
        )
        return [(row[0], row[1], row[2], row[3]) for row in rows]

    async def idempotency() -> list[tuple[str, str, str, int | None, bytes]]:
        rows = await run(
            "SELECT operation, idempotency_key, state, http_status, response_body "
            "FROM model.model_idempotency ORDER BY idempotency_key"
        )
        return [(row[0], row[1], row[2], row[3], row[4] or b"") for row in rows]

    async def invocation_rows() -> list[dict[str, object]]:
        rows = await run(
            "SELECT operation, status, route_revision, endpoint_id, provider_model_id, "
            "provider_request_id, prompt_tokens, completion_tokens, total_tokens, finish_reason, "
            "error_code, latency_ms FROM model.model_invocations ORDER BY created_at, invocation_id"
        )
        keys = (
            "operation",
            "status",
            "route_revision",
            "endpoint_id",
            "provider_model_id",
            "provider_request_id",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "finish_reason",
            "error_code",
            "latency_ms",
        )
        return [dict(zip(keys, row, strict=True)) for row in rows]

    return Rig(
        uow=services.uow,
        clock=clock,
        provider=provider,
        renderer=renderer,
        services=services,
        count=count,
        events=events,
        idempotency=idempotency,
        invocation_rows=invocation_rows,
    )


_MEMORY_TABLES = {
    "models": "models",
    "model_endpoints": "endpoints",
    "model_aliases": "aliases",
    "route_revisions": "revisions",
    "model_invocations": "invocations",
    "model_idempotency": "idempotency",
    "model_events": "events",
}


def invocation_row(invocation: ModelInvocation) -> dict[str, object]:
    """与 PostgreSQL 读取列一致的调用记录投影。"""

    finish = invocation.finish_reason
    return {
        "operation": invocation.operation,
        "status": invocation.status.value,
        "route_revision": invocation.route_revision,
        "endpoint_id": invocation.endpoint_id,
        "provider_model_id": invocation.provider_model_id,
        "provider_request_id": invocation.provider_request_id,
        "prompt_tokens": invocation.usage.prompt_tokens,
        "completion_tokens": invocation.usage.completion_tokens,
        "total_tokens": invocation.usage.total_tokens,
        "finish_reason": None if finish is None else finish.value,
        "error_code": invocation.error_code,
        "latency_ms": invocation.latency_ms,
    }


# ---- 路由解析的损坏快照与数据区域过滤 ----


class _ProxyRegistry:
    """包装真实仓储并按需改写个别读取，用来模拟损坏的注册表快照。"""

    def __init__(self, inner: Any, **overrides: Any) -> None:
        self._inner = inner
        self._overrides = overrides

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._inner, name)


class _ProxySession:
    def __init__(self, inner: Any, registry: Any) -> None:
        self._inner = inner
        self.registry = registry

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _returns(value: Any) -> Callable[..., Awaitable[Any]]:
    async def call(*args: Any, **kwargs: Any) -> Any:
        return value

    return call


@pytest.mark.asyncio
async def test_route_resolution_handles_inconsistent_snapshots_and_regions() -> None:
    rig = harness()
    await rig.publish("chat", "e1", "e2")
    await rig.publish("other", "e3", model_id="m2")
    async with rig.uow(CALLER_A) as tx:
        real = tx.registry
        missing_revision = _ProxySession(
            tx, _ProxyRegistry(real, get_route_revision=_returns(None))
        )
        with pytest.raises(ModelUnavailable):
            await load_snapshot(missing_revision, CALLER_A, "chat")  # type: ignore[arg-type]

        missing_model = _ProxySession(tx, _ProxyRegistry(real, get_model=_returns(None)))
        with pytest.raises(ModelUnavailable):
            await load_snapshot(missing_model, CALLER_A, "chat")  # type: ignore[arg-type]

        unpublished = ModelAlias(alias="draft", model_id="m1", current_revision=0)

        drafts = _ProxySession(tx, _ProxyRegistry(real, list_aliases=_returns((unpublished,))))
        assert await published_snapshots(drafts, CALLER_A) == ()  # type: ignore[arg-type]

        snapshot = await load_snapshot(tx, CALLER_A, "chat")
        wanted = RouteRequirements(
            capability="chat", tools=False, json_schema=False, vision=False, data_region="eu"
        )
        with pytest.raises(RouteUnavailable):
            await filter_endpoints(tx, CALLER_A, snapshot, wanted)

        vanished = _ProxySession(tx, _ProxyRegistry(real, get_endpoint=_returns(None)))
        with pytest.raises(RouteUnavailable):
            await filter_endpoints(vanished, CALLER_A, snapshot, wanted)  # type: ignore[arg-type]

        foreign = replace(
            snapshot.revision,
            candidates=(snapshot.revision.candidates[0],),
            policy=RoutePolicy(allow_failover=True, data_region="eu"),
        )
        abroad = _ProxySession(
            tx,
            _ProxyRegistry(
                real, get_endpoint=_returns(replace(route_endpoints(rig)[0], data_region="eu"))
            ),
        )
        with pytest.raises(RouteUnavailable):
            await filter_endpoints(abroad, CALLER_A, snapshot, wanted)  # type: ignore[arg-type]
        aligned = RouteSnapshot(revision=foreign, model=snapshot.model)
        kept = await filter_endpoints(abroad, CALLER_A, aligned, requirements("chat"))  # type: ignore[arg-type]
        assert [item.data_region for item in kept] == ["eu"]


def route_endpoints(rig: Harness) -> tuple[ModelEndpoint, ...]:
    return tuple(rig.uow._state.endpoints.values())
