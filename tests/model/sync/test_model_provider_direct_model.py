"""direct-model provider 契约：真实本地假上游 + 完整 egress/连接池/send_once 路径。"""

from __future__ import annotations

import asyncio
import base64
import struct
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field, replace

import pytest
import pytest_asyncio
from model.sync.conftest import BackgroundCloser
from model.sync.upstream import (
    CHAT_PATH,
    EMBEDDINGS_PATH,
    RERANK_PATH,
    UPSTREAM_HOST,
    EgressBundle,
    FakeUpstream,
    LoopbackResolver,
    ScriptedResponse,
    make_egress,
)

from ars.domains.model.domain.models import Usage
from ars.domains.model.providers import (
    ChatMessage,
    ChatRequest,
    ChatResult,
    DirectModelProvider,
    EgressPolicyCache,
    EmbeddingRequest,
    EmbeddingResult,
    EncodingFormat,
    EndpointBinding,
    ModelProviderSPI,
    ProviderContext,
    ProviderError,
    ProviderErrorCode,
    RerankRequest,
    RerankResult,
    SecretResolver,
)
from ars.plugin_runtime.egress_policy import EgressLimits, PoolKey, SecretMaterial

SECRET = "test-secret-value-7f3a"
SECRET_ENV = "D07_TEST_UPSTREAM_SECRET"
BASE_URL = f"https://{UPSTREAM_HOST}/v1"
PROVIDER_MODEL = "provider-model-1"
CUSTOM_PORT = 8443
CACHE_CAPACITY = 2
PUBLIC_IPV6 = "2001:4860:4860::8888"
MESSAGES = (ChatMessage(role="system", content="sys"), ChatMessage(role="user", content="hi"))
MAPPED_MESSAGES = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]
CHAT_OK = {
    "id": "chatcmpl-abc123",
    "model": "upstream-chat-model",
    "choices": [
        {"index": 0, "message": {"role": "assistant", "content": "你好"}, "finish_reason": "stop"}
    ],
    "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
}
CHAT_USAGE = Usage(prompt_tokens=3, completion_tokens=2, total_tokens=5)
EMBED_OK = {
    "id": "embd-1",
    "model": "upstream-embed-model",
    "data": [{"index": 0, "embedding": [0.5, -0.25, 1.0, 0.0]}],
    "usage": {"prompt_tokens": 4, "total_tokens": 4},
}
EMBED_USAGE = Usage(prompt_tokens=4, completion_tokens=0, total_tokens=4)
RERANK_OK = {
    "id": "rr-1",
    "model": "upstream-rerank-model",
    "results": [{"index": 1, "relevance_score": 0.9}, {"index": 0, "relevance_score": 0.1}],
}
POOL_KEY = PoolKey("model", "direct-model", "caller", UPSTREAM_HOST)
MINIMAL_CHAT = ChatRequest(
    messages=MESSAGES,
    max_completion_tokens=None,
    temperature=None,
    top_p=None,
    frequency_penalty=None,
    presence_penalty=None,
    stop=None,
    user="end-user",
)
FULL_CHAT = replace(
    MINIMAL_CHAT,
    max_completion_tokens=64,
    temperature=0.2,
    top_p=0.9,
    frequency_penalty=0.1,
    presence_penalty=-0.1,
    stop=("<|end|>", "\n\n"),
)


def _binding(base_url: str = BASE_URL, **overrides: str) -> EndpointBinding:
    fields = {
        "endpoint_id": "endpoint-1",
        "provider_model_id": PROVIDER_MODEL,
        "base_url": base_url,
        "secret_ref": f"env:{SECRET_ENV}",
        "data_region": "cn",
    }
    return EndpointBinding(**(fields | overrides))


def _context(deadline: float | None = None) -> ProviderContext:
    return ProviderContext(
        tenant_id="tenant", caller_id="caller", request_id="request-1", deadline=deadline
    )


def _embed(
    *,
    inputs: tuple[str, ...] = ("alpha", "beta"),
    dimensions: int | None = None,
    encoding_format: EncodingFormat = "float",
) -> EmbeddingRequest:
    return EmbeddingRequest(input=inputs, dimensions=dimensions, encoding_format=encoding_format)


def _rerank(*, top_n: int | None = None) -> RerankRequest:
    return RerankRequest(query="q", documents=("d0", "d1"), top_n=top_n)


@dataclass
class StaticSecrets:
    secret: str = SECRET
    calls: list[tuple[str, ProviderContext]] = field(default_factory=list)

    async def resolve(self, *, reference: str, context: ProviderContext) -> SecretMaterial:
        self.calls.append((reference, context))
        return SecretMaterial(self.secret)


class _BrokenSecrets:
    async def resolve(self, *, reference: str, context: ProviderContext) -> SecretMaterial:
        del reference, context
        raise RuntimeError("vault detail")


class _SentClaimingSecrets:
    async def resolve(self, *, reference: str, context: ProviderContext) -> SecretMaterial:
        del reference, context
        raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=True)


def _direct(
    bundle: EgressBundle,
    *,
    secrets: SecretResolver | None = None,
    cache: EgressPolicyCache | None = None,
) -> DirectModelProvider:
    return DirectModelProvider(
        pool=bundle.pool,
        limits=bundle.limits,
        resolver=bundle.resolver,
        secret_resolver=secrets or StaticSecrets(),
        policy_cache=cache,
    )


@pytest.fixture
def server() -> Iterator[FakeUpstream]:
    with FakeUpstream() as upstream:
        upstream.respond(CHAT_PATH, json_body=CHAT_OK)
        upstream.respond(EMBEDDINGS_PATH, json_body=EMBED_OK)
        upstream.respond(RERANK_PATH, json_body=RERANK_OK)
        yield upstream


@pytest_asyncio.fixture
async def provider(
    server: FakeUpstream, background: BackgroundCloser
) -> AsyncIterator[DirectModelProvider]:
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    yield _direct(bundle)


async def _chat(provider: DirectModelProvider, request: ChatRequest = MINIMAL_CHAT) -> ChatResult:
    return await provider.invoke_chat(binding=_binding(), request=request, context=_context())


@pytest.mark.asyncio
async def test_implements_spi_and_maps_only_provided_chat_fields(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    assert isinstance(provider, ModelProviderSPI)
    assert provider.provider_id == "direct-model"
    assert provider.protocol_version == "1.0.0"

    result = await _chat(provider, FULL_CHAT)

    request = server.last(CHAT_PATH)
    assert request.method == "POST"
    assert request.path == CHAT_PATH
    assert request.json == {
        "model": PROVIDER_MODEL,
        "messages": MAPPED_MESSAGES,
        "max_completion_tokens": 64,
        "temperature": 0.2,
        "top_p": 0.9,
        "frequency_penalty": 0.1,
        "presence_penalty": -0.1,
        "stop": ["<|end|>", "\n\n"],
    }
    assert request.headers["authorization"] == f"Bearer {SECRET}"
    assert request.headers["host"] == UPSTREAM_HOST
    assert request.headers["content-type"] == "application/json"
    assert result == ChatResult(
        content="你好",
        finish_reason="stop",
        usage=CHAT_USAGE,
        provider_request_id="chatcmpl-abc123",
        provider_model="upstream-chat-model",
    )
    assert server.count(CHAT_PATH) == 1


@pytest.mark.asyncio
async def test_minimal_chat_omits_optional_fields_and_user(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    await _chat(provider)

    body = server.last(CHAT_PATH).json
    assert isinstance(body, dict)
    assert set(body) == {"model", "messages"}
    assert body["messages"] == MAPPED_MESSAGES


@pytest.mark.asyncio
async def test_secret_resolver_receives_reference_and_context(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    secrets = StaticSecrets()
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = _direct(bundle, secrets=secrets)

    await _chat(provider)

    assert isinstance(secrets, SecretResolver)
    assert secrets.calls == [(f"env:{SECRET_ENV}", _context())]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "usage",
    [
        "many",
        {"prompt_tokens": 1, "total_tokens": 1},
        {"prompt_tokens": -1, "completion_tokens": 0, "total_tokens": -1},
        {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 3},
        {"prompt_tokens": 1.0, "completion_tokens": 0, "total_tokens": 1},
        {"prompt_tokens": True, "completion_tokens": 0, "total_tokens": 1},
    ],
)
async def test_chat_usage_is_unknown_when_missing_or_invalid(
    provider: DirectModelProvider, server: FakeUpstream, usage: object
) -> None:
    server.respond(CHAT_PATH, json_body={**CHAT_OK, "usage": usage})

    result = await _chat(provider)

    assert result.usage == Usage.unknown()
    assert not result.usage.known
    assert result.content == "你好"


@pytest.mark.asyncio
async def test_chat_without_usage_falls_back_to_binding_model_and_none_request_id(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    server.respond(CHAT_PATH, json_body={"choices": CHAT_OK["choices"]})

    result = await _chat(provider)

    assert result == ChatResult(
        content="你好",
        finish_reason="stop",
        usage=Usage.unknown(),
        provider_request_id=None,
        provider_model=PROVIDER_MODEL,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document",
    [
        {},
        {"choices": []},
        {"choices": ["not-an-object"]},
        {"choices": [{"message": {"content": "x"}}]},
        {"choices": [{"message": {"content": "x"}, "finish_reason": None}]},
        {"choices": [{"message": {"content": None}, "finish_reason": "stop"}]},
        {"choices": [{"finish_reason": "stop"}]},
    ],
)
async def test_chat_shape_errors_are_invalid_response(
    provider: DirectModelProvider, server: FakeUpstream, document: dict[str, object]
) -> None:
    server.respond(CHAT_PATH, json_body=document)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.INVALID_RESPONSE
    assert raised.value.sent
    assert not raised.value.outcome_unknown


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"<html>gateway</html>", b"\xff\xfe", b'{"choices": NaN}'])
async def test_non_json_or_non_finite_chat_body_is_invalid_response(
    provider: DirectModelProvider, server: FakeUpstream, body: bytes
) -> None:
    server.respond(CHAT_PATH, body=body)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.INVALID_RESPONSE
    assert raised.value.sent


@pytest.mark.asyncio
async def test_embeddings_map_request_and_normalize_float_vectors(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    server.respond(
        EMBEDDINGS_PATH,
        json_body={**EMBED_OK, "data": [{"index": 0, "embedding": [0.5, -0.25, 1, 0]}]},
    )
    request = _embed(inputs=("alpha",), dimensions=4)

    result = await provider.embed(binding=_binding(), request=request, context=_context())

    assert server.last(EMBEDDINGS_PATH).json == {
        "model": PROVIDER_MODEL,
        "input": ["alpha"],
        "encoding_format": "float",
        "dimensions": 4,
    }
    assert result == EmbeddingResult(
        vectors=((0.5, -0.25, 1.0, 0.0),),
        usage=EMBED_USAGE,
        provider_request_id="embd-1",
        provider_model="upstream-embed-model",
    )


@pytest.mark.asyncio
async def test_embeddings_decode_base64_little_endian_float32(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    raw = struct.pack("<3f", 0.1, 0.2, 0.3)
    encoded = base64.b64encode(raw).decode("ascii")
    server.respond(
        EMBEDDINGS_PATH,
        json_body={**EMBED_OK, "data": [{"index": 0, "embedding": encoded}]},
    )
    request = _embed(inputs=("alpha",), dimensions=3, encoding_format="base64")

    result = await provider.embed(binding=_binding(), request=request, context=_context())

    assert server.last(EMBEDDINGS_PATH).json["encoding_format"] == "base64"
    assert result.vectors == (pytest.approx((0.1, 0.2, 0.3)),)
    assert result.usage == EMBED_USAGE


@pytest.mark.asyncio
async def test_embeddings_without_dimensions_omit_field_and_decode_base64(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    raw = struct.pack("<2f", 1.5, -2.5)
    encoded = base64.b64encode(raw).decode("ascii")
    server.respond(
        EMBEDDINGS_PATH,
        json_body={**EMBED_OK, "data": [{"index": 0, "embedding": encoded}]},
    )
    request = _embed(inputs=("alpha",))

    result = await provider.embed(binding=_binding(), request=request, context=_context())

    assert "dimensions" not in server.last(EMBEDDINGS_PATH).json
    assert result.vectors == ((1.5, -2.5),)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("embedding", "dimensions"),
    [
        ([1.0, 2.0], 3),
        ([1.0, "2.0"], 2),
        ([1.0, True], 2),
        ([], None),
        ("not-base64!", None),
        ("AAAAAAA", 2),
        ("AAAAAAAA", 1),
        ("", None),
        (None, None),
    ],
)
async def test_embeddings_with_invalid_vector_shape_are_invalid_response(
    provider: DirectModelProvider,
    server: FakeUpstream,
    embedding: object,
    dimensions: int | None,
) -> None:
    server.respond(
        EMBEDDINGS_PATH,
        json_body={**EMBED_OK, "data": [{"index": 0, "embedding": embedding}]},
    )
    request = _embed(inputs=("alpha",), dimensions=dimensions)

    with pytest.raises(ProviderError) as raised:
        await provider.embed(binding=_binding(), request=request, context=_context())

    assert raised.value.code is ProviderErrorCode.INVALID_RESPONSE
    assert raised.value.sent


@pytest.mark.asyncio
async def test_embeddings_count_mismatch_is_invalid_response(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    server.respond(EMBEDDINGS_PATH, json_body={"data": EMBED_OK["data"]})
    request = _embed(inputs=("alpha", "beta"))

    with pytest.raises(ProviderError) as raised:
        await provider.embed(binding=_binding(), request=request, context=_context())

    assert raised.value.code is ProviderErrorCode.INVALID_RESPONSE


@pytest.mark.asyncio
async def test_embeddings_without_usage_or_ids_are_unknown_with_binding_fallback(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    server.respond(EMBEDDINGS_PATH, json_body={"data": EMBED_OK["data"]})
    request = _embed(inputs=("alpha",))

    result = await provider.embed(binding=_binding(), request=request, context=_context())

    assert result.usage == Usage.unknown()
    assert result.provider_request_id is None
    assert result.provider_model == PROVIDER_MODEL


@pytest.mark.asyncio
async def test_rerank_maps_request_and_results(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    result = await provider.rerank(binding=_binding(), request=_rerank(top_n=2), context=_context())

    assert server.last(RERANK_PATH).json == {
        "model": PROVIDER_MODEL,
        "query": "q",
        "documents": ["d0", "d1"],
        "top_n": 2,
    }
    assert result == RerankResult(
        results=((1, 0.9), (0, 0.1)),
        usage=Usage.unknown(),
        provider_request_id="rr-1",
        provider_model="upstream-rerank-model",
    )


@pytest.mark.asyncio
async def test_rerank_without_top_n_omits_field_and_reports_usage(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    server.respond(
        RERANK_PATH, json_body={**RERANK_OK, "usage": {"prompt_tokens": 2, "total_tokens": 2}}
    )

    result = await provider.rerank(binding=_binding(), request=_rerank(), context=_context())

    assert "top_n" not in server.last(RERANK_PATH).json
    assert result.results == ((1, 0.9), (0, 0.1))
    assert result.usage == Usage(prompt_tokens=2, completion_tokens=0, total_tokens=2)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "results",
    [
        "none",
        ["not-an-object"],
        [{"index": "0", "relevance_score": 0.5}],
        [{"index": -1, "relevance_score": 0.5}],
        [{"index": True, "relevance_score": 0.5}],
        [{"index": 0, "relevance_score": "0.5"}],
        [{"index": 0, "relevance_score": True}],
        [{"index": 0}],
    ],
)
async def test_rerank_with_invalid_results_is_invalid_response(
    provider: DirectModelProvider, server: FakeUpstream, results: object
) -> None:
    server.respond(RERANK_PATH, json_body={"results": results})

    with pytest.raises(ProviderError) as raised:
        await provider.rerank(binding=_binding(), request=_rerank(), context=_context())

    assert raised.value.code is ProviderErrorCode.INVALID_RESPONSE
    assert raised.value.sent


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [302, 400, 401, 429, 500, 502, 503])
async def test_non_2xx_status_is_upstream_status_without_retry_or_redirect(
    provider: DirectModelProvider, server: FakeUpstream, status: int
) -> None:
    server.respond(CHAT_PATH, status=status, json_body={"error": {"message": "upstream detail"}})

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.UPSTREAM_STATUS
    assert raised.value.sent
    assert not raised.value.outcome_unknown
    assert server.count() == 1
    assert "upstream detail" not in str(raised.value)
    assert SECRET not in str(raised.value)
    assert BASE_URL not in str(raised.value)


@pytest.mark.asyncio
async def test_timeout_after_send_is_outcome_unknown(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    bundle = make_egress(server, limits=EgressLimits(total_timeout_seconds=0.2))
    background.add(bundle.pool.close)
    provider = _direct(bundle)
    server.respond(CHAT_PATH, json_body=CHAT_OK, delay_seconds=1.0)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.TIMEOUT
    assert raised.value.sent
    assert raised.value.outcome_unknown
    assert server.count(CHAT_PATH) == 1


@pytest.mark.asyncio
async def test_deadline_in_the_past_fails_before_send(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    deadline = asyncio.get_running_loop().time() - 1

    with pytest.raises(ProviderError) as raised:
        await provider.invoke_chat(
            binding=_binding(), request=MINIMAL_CHAT, context=_context(deadline)
        )

    assert raised.value.code is ProviderErrorCode.TIMEOUT
    assert not raised.value.sent
    assert not raised.value.outcome_unknown
    assert server.count() == 0


@pytest.mark.asyncio
async def test_slow_dns_resolution_hits_deadline_before_send(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    class SlowResolver(LoopbackResolver):
        async def resolve(self, host: str, port: int) -> tuple[str, ...]:
            await asyncio.sleep(1.0)
            return tuple(await super().resolve(host, port))

    bundle = make_egress(server, resolver=SlowResolver())
    background.add(bundle.pool.close)
    provider = _direct(bundle)
    deadline = asyncio.get_running_loop().time() + 0.1

    with pytest.raises(ProviderError) as raised:
        await provider.invoke_chat(
            binding=_binding(), request=MINIMAL_CHAT, context=_context(deadline)
        )

    assert raised.value.code is ProviderErrorCode.TIMEOUT
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
async def test_resolver_failure_is_transport_failure_before_send(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    class BrokenResolver(LoopbackResolver):
        async def resolve(self, host: str, port: int) -> tuple[str, ...]:
            del host, port
            raise RuntimeError("dns detail")

    bundle = make_egress(server, resolver=BrokenResolver())
    background.add(bundle.pool.close)
    provider = _direct(bundle)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.TRANSPORT_FAILURE
    assert not raised.value.sent
    assert "dns detail" not in str(raised.value)
    assert server.count() == 0


@pytest.mark.asyncio
async def test_non_global_target_is_policy_denied_before_send(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    bundle = make_egress(server, resolver=LoopbackResolver({UPSTREAM_HOST: ("127.0.0.1",)}))
    background.add(bundle.pool.close)
    provider = _direct(bundle)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.POLICY_DENIED
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reflected",
    [SECRET, base64.b64encode(SECRET.encode()).decode("ascii")],
)
@pytest.mark.parametrize("status", [200, 500])
async def test_secret_reflection_is_detected_before_status_handling(
    provider: DirectModelProvider, server: FakeUpstream, reflected: str, status: int
) -> None:
    server.respond(CHAT_PATH, status=status, json_body={**CHAT_OK, "echo": reflected})

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.SECRET_REFLECTION
    assert raised.value.sent
    assert SECRET not in str(raised.value)


@pytest.mark.asyncio
async def test_secret_in_response_header_is_reflection(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    server.respond_with(
        CHAT_PATH, ScriptedResponse(json_body=CHAT_OK, headers=(("x-debug", SECRET),))
    )

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.SECRET_REFLECTION


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "base_url",
    [
        "http://upstream.example.test/v1",
        "",
        "ftp://upstream.example.test/v1",
        "https://user:pw@upstream.example.test/v1",
        "https://upstream.example.test/v1?x=1",
        "https://upstream.example.test/v1#frag",
        "https://upstream.example.test:99999/v1",
        "https://upstream.example.test/%2fadmin",
    ],
)
async def test_invalid_or_plaintext_base_url_is_invalid_config_before_send(
    provider: DirectModelProvider, server: FakeUpstream, base_url: str
) -> None:
    with pytest.raises(ProviderError) as raised:
        await provider.invoke_chat(
            binding=_binding(base_url), request=MINIMAL_CHAT, context=_context()
        )

    assert raised.value.code is ProviderErrorCode.INVALID_CONFIG
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("overrides", [{"provider_model_id": ""}, {"secret_ref": ""}])
async def test_empty_binding_fields_are_invalid_config(
    provider: DirectModelProvider, server: FakeUpstream, overrides: dict[str, str]
) -> None:
    with pytest.raises(ProviderError) as raised:
        await provider.invoke_chat(
            binding=_binding(**overrides), request=MINIMAL_CHAT, context=_context()
        )

    assert raised.value.code is ProviderErrorCode.INVALID_CONFIG
    assert server.count() == 0


@pytest.mark.asyncio
async def test_custom_port_and_ipv6_literal_hosts_are_preserved(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = _direct(bundle)

    await provider.invoke_chat(
        binding=_binding(f"https://{UPSTREAM_HOST}:{CUSTOM_PORT}/v1"),
        request=MINIMAL_CHAT,
        context=_context(),
    )
    await provider.invoke_chat(
        binding=_binding(f"https://[{PUBLIC_IPV6}]/v1"), request=MINIMAL_CHAT, context=_context()
    )

    assert server.requests[0].headers["host"] == f"{UPSTREAM_HOST}:{CUSTOM_PORT}"
    assert server.requests[1].headers["host"] == f"[{PUBLIC_IPV6}]"
    key = PoolKey("model", "direct-model", "caller", PUBLIC_IPV6)
    assert bundle.pool.stats(key).in_flight == 0


@pytest.mark.asyncio
async def test_environment_secret_provider_resolves_env_reference(
    server: FakeUpstream, background: BackgroundCloser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SECRET_ENV, "from-env")
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = DirectModelProvider(pool=bundle.pool, limits=bundle.limits, resolver=bundle.resolver)

    await _chat(provider)

    assert server.last(CHAT_PATH).headers["authorization"] == "Bearer from-env"


@pytest.mark.asyncio
async def test_missing_environment_secret_is_secret_unavailable(
    server: FakeUpstream, background: BackgroundCloser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(SECRET_ENV, raising=False)
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = DirectModelProvider(pool=bundle.pool, limits=bundle.limits, resolver=bundle.resolver)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.SECRET_UNAVAILABLE
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
async def test_malformed_env_reference_is_invalid_config(
    server: FakeUpstream, background: BackgroundCloser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SECRET_ENV, "from-env")
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = DirectModelProvider(pool=bundle.pool, limits=bundle.limits, resolver=bundle.resolver)

    with pytest.raises(ProviderError) as raised:
        await provider.invoke_chat(
            binding=_binding(secret_ref="vault://not-env"),
            request=MINIMAL_CHAT,
            context=_context(),
        )

    assert raised.value.code is ProviderErrorCode.INVALID_CONFIG
    assert server.count() == 0


@pytest.mark.asyncio
async def test_broken_secret_resolver_is_secret_unavailable(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    broken = DirectModelProvider(
        pool=provider._pool, limits=provider._limits, secret_resolver=_BrokenSecrets()
    )

    with pytest.raises(ProviderError) as raised:
        await _chat(broken)

    assert raised.value.code is ProviderErrorCode.SECRET_UNAVAILABLE
    assert not raised.value.sent
    assert "vault detail" not in str(raised.value)
    assert server.count() == 0


@pytest.mark.asyncio
async def test_resolver_provider_error_is_normalized_to_not_sent(
    provider: DirectModelProvider,
) -> None:
    mislabelled = DirectModelProvider(
        pool=provider._pool, limits=provider._limits, secret_resolver=_SentClaimingSecrets()
    )

    with pytest.raises(ProviderError) as raised:
        await _chat(mislabelled)

    assert raised.value.code is ProviderErrorCode.INVALID_CONFIG
    assert not raised.value.sent


@pytest.mark.asyncio
async def test_non_latin1_secret_is_invalid_config_before_send(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = _direct(bundle, secrets=StaticSecrets(secret="secret-\U0001f512"))

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.INVALID_CONFIG
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
async def test_nan_temperature_is_invalid_config_before_send(
    provider: DirectModelProvider, server: FakeUpstream
) -> None:
    with pytest.raises(ProviderError) as raised:
        await _chat(provider, replace(MINIMAL_CHAT, temperature=float("nan")))

    assert raised.value.code is ProviderErrorCode.INVALID_CONFIG
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
async def test_request_body_over_limit_fails_before_send(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    bundle = make_egress(server, limits=EgressLimits(max_request_body_bytes=8))
    background.add(bundle.pool.close)
    provider = _direct(bundle)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.REQUEST_TOO_LARGE
    assert not raised.value.sent
    assert server.count() == 0


@pytest.mark.asyncio
async def test_response_body_over_limit_is_response_too_large(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    bundle = make_egress(server, limits=EgressLimits(max_response_body_bytes=8))
    background.add(bundle.pool.close)
    provider = _direct(bundle)

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.RESPONSE_TOO_LARGE
    assert raised.value.sent


@pytest.mark.asyncio
async def test_transport_failure_marks_pool_faulted_and_is_outcome_unknown(
    server: FakeUpstream, provider: DirectModelProvider
) -> None:
    server.stop()

    with pytest.raises(ProviderError) as raised:
        await _chat(provider)

    assert raised.value.code is ProviderErrorCode.TRANSPORT_FAILURE
    assert raised.value.sent
    assert raised.value.outcome_unknown
    assert provider._pool.stats(POOL_KEY).faulted

    with pytest.raises(ProviderError) as unavailable:
        await _chat(provider)

    assert unavailable.value.code is ProviderErrorCode.TRANSPORT_FAILURE
    assert not unavailable.value.sent


@pytest.mark.asyncio
async def test_success_reports_pool_health(provider: DirectModelProvider) -> None:
    await _chat(provider)

    stats = provider._pool.stats(POOL_KEY)
    assert not stats.faulted
    assert stats.in_flight == 0


@pytest.mark.asyncio
async def test_policy_cache_reuses_per_base_url_and_evicts_oldest(
    server: FakeUpstream, background: BackgroundCloser
) -> None:
    cache = EgressPolicyCache(max_entries=CACHE_CAPACITY)
    bundle = make_egress(server)
    background.add(bundle.pool.close)
    provider = _direct(bundle, cache=cache)
    base_urls = (
        BASE_URL,
        BASE_URL,
        f"https://{UPSTREAM_HOST}/v2",
        f"https://{UPSTREAM_HOST}/v3",
    )
    for path in ("/v2/chat/completions", "/v3/chat/completions"):
        server.respond(path, json_body=CHAT_OK)

    cache_sizes = []
    for base_url in base_urls:
        await provider.invoke_chat(
            binding=_binding(base_url), request=MINIMAL_CHAT, context=_context()
        )
        cache_sizes.append(len(cache))

    assert cache_sizes == [1, 1, CACHE_CAPACITY, CACHE_CAPACITY]
    with pytest.raises(ValueError):
        EgressPolicyCache(max_entries=0)
