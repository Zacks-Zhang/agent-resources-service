"""API 层单元（无数据库）：认证、依赖、problem 正文、原生/OpenAI 渲染器与请求模型。"""

from __future__ import annotations

import base64
import json
import struct
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.requests import Request

import ars.domains.model.api as api_package
from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import CallerScopeAuthenticator, encode_scope_token
from ars.domains.model.api import errors as api_errors
from ars.domains.model.api.auth import ModelPrincipal, ModelRequestAuthenticator
from ars.domains.model.api.dependencies import (
    _environment_authenticator,
    require_idempotency_key,
    services,
)
from ars.domains.model.api.responses import NativeRenderer, base64_embedding
from ars.domains.model.api.schemas import (
    CapabilitiesIn,
    ChatCompletionsIn,
    EmbeddingsIn,
    RerankIn,
)
from ars.domains.model.domain.errors import (
    AliasNotFound,
    AuthenticationRequired,
    CallerScopeMismatch,
    CallerScopeUnavailable,
    CircuitOpen,
    IdempotencyKeyRequired,
    InvalidRequest,
    InvalidUpstreamResponse,
    ModelUnavailable,
    RateLimited,
    UnsupportedDimensions,
    UpstreamFailed,
    UsageUnavailable,
)
from ars.domains.model.domain.models import (
    FinishReason,
    InvocationStatus,
    ModelInvocation,
    Usage,
)
from ars.domains.model.domain.scope import (
    MODEL_ADMIN_SCOPE,
    MODEL_CALLER_SCOPE,
    CallerScope,
    credential_digest,
)
from ars.domains.model.openai.errors import (
    SHOULD_RETRY_HEADER,
    RequestTooLarge,
    UnsupportedParameter,
    unsupported_endpoint_response,
)
from ars.domains.model.openai.responses import OpenAIREnderer
from ars.domains.model.openai.router import OpenAIApiRoute
from ars.domains.model.openai.schemas import ChatCompletionsIn as OpenAIChatIn
from ars.domains.model.openai.schemas import EmbeddingsIn as OpenAIEmbeddingsIn
from ars.domains.model.openai.schemas import request_error
from ars.domains.model.providers.spi import (
    ChatResult,
    EmbeddingResult,
    RerankResult,
)

NOW_MOMENT = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TENANT = "tenant-1"
CALLER = CallerScope(tenant_id=TENANT, caller_id="caller-a")
KEY = b"unit-caller-scope-key-0123456789abcdef"
SCOPES = frozenset({MODEL_CALLER_SCOPE, MODEL_ADMIN_SCOPE})
INVOCATION = ModelInvocation(
    invocation_id=UUID("12345678-1234-5678-1234-567812345678"),
    operation="model.chat_completions",
    request_hash="sha256:" + "a" * 64,
    alias="chat",
    status=InvocationStatus.SUCCEEDED,
    usage=Usage(prompt_tokens=3, completion_tokens=5, total_tokens=8),
    created_at=NOW_MOMENT,
    route_revision=1,
    endpoint_id="e-1",
    provider_model_id="upstream-chat",
    provider_request_id="req-1",
    finish_reason=FinishReason.STOP,
    latency_ms=7,
    error_code=None,
    completed_at=NOW_MOMENT + timedelta(milliseconds=7),
)
CHAT_RESULT = ChatResult(
    content="pong",
    finish_reason="stop",
    usage=Usage(prompt_tokens=3, completion_tokens=5, total_tokens=8),
    provider_request_id="req-1",
    provider_model="upstream-chat",
)
EMBED_RESULT = EmbeddingResult(
    vectors=((0.25, -0.5, 1.0), (2.0, 4.0, 8.0)),
    usage=Usage(prompt_tokens=2, completion_tokens=0, total_tokens=2),
    provider_request_id="req-embed",
    provider_model="upstream-embed",
)
RETRY_MS = 1500
CIRCUIT_RETRY_MS = 100
HEX_ID_LENGTH = 32
DIMENSIONS = 3
CAPABILITY_NAMES = ("chat", "tools", "vision", "embedding", "rerank", "json_schema", "stream")
RERANK_RESULT = RerankResult(
    results=((1, 0.9), (0, 0.1)),
    usage=Usage(prompt_tokens=2, completion_tokens=0, total_tokens=2),
    provider_request_id="req-rank",
    provider_model="upstream-rank",
)


def _token(*, caller_id: str = "caller-a", scopes: frozenset[str] = SCOPES) -> str:
    return encode_scope_token(
        tenant_id=TENANT,
        caller_id=caller_id,
        scopes=sorted(scopes),
        expires_at=NOW_MOMENT + timedelta(hours=1),
        key=KEY,
    )


def _authenticator() -> ModelRequestAuthenticator:
    return ModelRequestAuthenticator(
        scopes=CallerScopeAuthenticator(key=KEY, clock=lambda: NOW_MOMENT)
    )


def _openai_body(**extra: Any) -> dict[str, Any]:
    return {"model": "chat", "messages": [{"role": "user", "content": "hi"}], **extra}


# ---------- 认证与依赖 ----------


@pytest.mark.asyncio
async def test_authenticator_derives_principal_digest_without_actor_header() -> None:
    raw = _token()
    principal = await _authenticator().authenticate(scope_header=raw, caller_id="caller-a")
    assert principal == ModelPrincipal(
        caller=CALLER, scopes=SCOPES, principal_digest=credential_digest(raw)
    )
    assert "v1." not in principal.principal_digest


@pytest.mark.asyncio
async def test_authenticator_rejects_missing_bad_expired_and_mismatched_tokens() -> None:
    authenticator = _authenticator()
    with pytest.raises(AuthenticationRequired):
        await authenticator.authenticate(scope_header=None, caller_id=None)
    with pytest.raises(AuthenticationRequired):
        await authenticator.authenticate(scope_header="garbage", caller_id=None)
    expired = encode_scope_token(
        tenant_id=TENANT,
        caller_id="caller-a",
        scopes=sorted(SCOPES),
        expires_at=NOW_MOMENT - timedelta(seconds=1),
        key=KEY,
    )
    with pytest.raises(AuthenticationRequired):
        await authenticator.authenticate(scope_header=expired, caller_id=None)
    with pytest.raises(CallerScopeMismatch):
        await authenticator.authenticate(scope_header=_token(), caller_id="caller-b")


def test_principal_validates_its_fields() -> None:
    digest = credential_digest("raw")
    with pytest.raises(TypeError):
        ModelPrincipal(caller=cast(Any, "caller-a"), scopes=SCOPES, principal_digest=digest)
    with pytest.raises(ValueError):
        ModelPrincipal(caller=CALLER, scopes=frozenset(), principal_digest=digest)
    with pytest.raises(ValueError):
        ModelPrincipal(caller=CALLER, scopes=SCOPES, principal_digest="plain")


def test_environment_authenticator_fails_closed_without_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARS_CALLER_SCOPE_HMAC_KEY", raising=False)
    with pytest.raises(CallerScopeUnavailable):
        _environment_authenticator()


def test_services_dependency_requires_container() -> None:
    scope = {"type": "http", "app": FastAPI(), "headers": []}
    with pytest.raises(ModelUnavailable):
        services(Request(scope))


def test_idempotency_key_dependency() -> None:
    with pytest.raises(IdempotencyKeyRequired):
        require_idempotency_key(None)
    with pytest.raises(api_errors.ValidationProblem) as caught:
        require_idempotency_key("has space")
    assert caught.value.details[0]["field"] == "idempotency_key"
    assert require_idempotency_key("k-1") == "k-1"


# ---------- problem 正文 ----------


def test_problem_body_shapes_and_retry_after_rule() -> None:
    limited = RateLimited(retry_after_ms=RETRY_MS)
    body = api_errors.problem_body(limited, request_id="req-1")
    assert body["retryable"] is True and body["retry_after_ms"] == RETRY_MS
    assert api_errors.retry_after_headers(RETRY_MS) == {"retry-after": "2"}
    assert api_errors.retry_after_headers(None) == {}
    plain = api_errors.problem_body(AliasNotFound(), request_id="req-2")
    assert plain == {
        "type": "urn:ars:problem:alias_not_found",
        "title": "alias not found",
        "status": HTTPStatus.NOT_FOUND,
        "detail": "model alias is not found",
        "code": "alias_not_found",
        "request_id": "req-2",
        "retryable": False,
    }


def test_request_id_prefers_valid_header_and_validation_details_drop_input() -> None:
    assert api_errors.request_id("req-42") == "req-42"
    assert len(api_errors.request_id("bad id")) == HEX_ID_LENGTH
    try:
        ChatCompletionsIn.model_validate({"alias": "chat", "messages": [], "input": "secret"})
    except ValidationError as error:
        details = api_errors.validation_details(RequestValidationError(error.errors()))
    assert details[0]["code"] == "too_short"
    assert "field" in details[0]
    assert all("input" not in detail for detail in details)
    assert "secret" not in json.dumps(details)


def test_validation_body_is_422_invalid_request() -> None:
    body = api_errors.validation_body(
        [{"code": "missing", "message": "Field required"}], request_id="r"
    )
    assert body["status"] == HTTPStatus.UNPROCESSABLE_ENTITY
    assert body["code"] == "invalid_request"
    assert body["retryable"] is False


# ---------- 原生渲染器 ----------


def test_native_renderer_views() -> None:
    renderer = NativeRenderer()
    chat = json.loads(renderer.render_chat(INVOCATION, CHAT_RESULT).body)
    assert chat == {
        "invocation_id": "12345678-1234-5678-1234-567812345678",
        "alias": "chat",
        "model": "upstream-chat",
        "route_revision": 1,
        "provider_request_id": "req-1",
        "usage": {"status": "known", "prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8},
        "finish_reason": "stop",
        "content": "pong",
    }
    floats = json.loads(
        renderer.render_embeddings(INVOCATION, EMBED_RESULT, encoding_format="float").body
    )
    assert floats["dimensions"] == DIMENSIONS and floats["encoding_format"] == "float"
    assert floats["data"] == [
        {"index": 0, "embedding": [0.25, -0.5, 1.0]},
        {"index": 1, "embedding": [2.0, 4.0, 8.0]},
    ]
    encoded = json.loads(
        renderer.render_embeddings(INVOCATION, EMBED_RESULT, encoding_format="base64").body
    )
    assert encoded["encoding_format"] == "base64"
    raw = base64.b64decode(encoded["data"][0]["embedding"])
    assert struct.unpack("<3f", raw) == (0.25, -0.5, 1.0)
    rerank = json.loads(renderer.render_rerank(INVOCATION, RERANK_RESULT).body)
    assert rerank["results"] == [
        {"index": 1, "relevance_score": 0.9},
        {"index": 0, "relevance_score": 0.1},
    ]


def test_native_error_is_problem_with_retry_after() -> None:
    rendered = NativeRenderer().render_error(CircuitOpen(retry_after_ms=100))
    body = json.loads(rendered.body)
    assert rendered.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert rendered.headers == {"content-type": "application/problem+json", "retry-after": "1"}
    assert body["code"] == "circuit_open" and body["retryable"] is True
    assert body["retry_after_ms"] == CIRCUIT_RETRY_MS


def test_base64_embedding_rejects_unrepresentable_values() -> None:
    assert base64_embedding((1.0,)) == base64.b64encode(struct.pack("<f", 1.0)).decode()
    with pytest.raises(InvalidUpstreamResponse):
        base64_embedding((1e39,))


# ---------- OpenAI 渲染器与 envelope ----------


def test_openai_chat_renderer_omits_unknown_usage_and_echoes_alias() -> None:
    renderer = OpenAIREnderer()
    known = json.loads(renderer.render_chat(INVOCATION, CHAT_RESULT).body)
    assert known["id"] == "chatcmpl-12345678123456781234567812345678"
    assert known["object"] == "chat.completion"
    assert known["model"] == "chat"
    assert known["created"] == int(NOW_MOMENT.timestamp())
    assert known["usage"] == {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
    unknown = replace(CHAT_RESULT, usage=Usage.unknown())
    omitted = json.loads(renderer.render_chat(INVOCATION, unknown).body)
    assert "usage" not in omitted
    assert omitted["choices"] == [
        {"index": 0, "message": {"role": "assistant", "content": "pong"}, "finish_reason": "stop"}
    ]


def test_openai_embeddings_renderer_requires_usage_and_encodes_base64() -> None:
    renderer = OpenAIREnderer()
    body = json.loads(
        renderer.render_embeddings(INVOCATION, EMBED_RESULT, encoding_format="base64").body
    )
    assert body["object"] == "list" and body["model"] == "chat"
    assert body["usage"] == {"prompt_tokens": 2, "total_tokens": 2}
    assert base64.b64decode(body["data"][1]["embedding"]) == struct.pack("<3f", 2.0, 4.0, 8.0)
    unknown = EmbeddingResult(
        vectors=EMBED_RESULT.vectors,
        usage=Usage.unknown(),
        provider_request_id=None,
        provider_model="upstream-embed",
    )
    with pytest.raises(UsageUnavailable):
        renderer.render_embeddings(INVOCATION, unknown, encoding_format="float")
    with pytest.raises(NotImplementedError):
        renderer.render_rerank(INVOCATION, RERANK_RESULT)


ENVELOPE_CASES = [
    (
        InvalidRequest("bad", details={"param": "temperature"}),
        400,
        "invalid_request_error",
        "invalid_request",
        "false",
        None,
    ),
    (
        UnsupportedParameter(details={"param": "tools"}),
        400,
        "invalid_request_error",
        "unsupported_parameter",
        "false",
        None,
    ),
    (
        UnsupportedDimensions(),
        400,
        "invalid_request_error",
        "unsupported_dimensions",
        "false",
        None,
    ),
    (RequestTooLarge(), 413, "invalid_request_error", "request_too_large", "false", None),
    (
        AuthenticationRequired(),
        401,
        "authentication_error",
        "authentication_required",
        "false",
        None,
    ),
    (
        CallerScopeUnavailable("key missing"),
        503,
        "server_error",
        "caller_scope_unavailable",
        "false",
        None,
    ),
    (CallerScopeMismatch(), 403, "permission_error", "caller_scope_mismatch", "false", None),
    (AliasNotFound(), 404, "not_found_error", "model_not_found", "false", None),
    (
        IdempotencyKeyRequired(),
        400,
        "invalid_request_error",
        "idempotency_key_required",
        "false",
        None,
    ),
    (RateLimited(retry_after_ms=250), 429, "rate_limit_error", "rate_limit_exceeded", None, "1"),
    (UpstreamFailed(), 502, "server_error", "upstream_failed", "false", None),
    (CircuitOpen(retry_after_ms=5000), 503, "server_error", "circuit_open", "false", "5"),
    (ModelUnavailable(), 503, "server_error", "model_unavailable", "false", None),
]


@pytest.mark.parametrize("case", [pytest.param(case) for case in ENVELOPE_CASES])
def test_openai_error_envelope_matrix(
    case: tuple[Any, int, str, str, str | None, str | None],
) -> None:
    error, status, type_name, code, retry_header, retry_after = case
    rendered = OpenAIREnderer().render_error(error)
    body = json.loads(rendered.body)["error"]
    assert rendered.status_code == status
    assert (body["type"], body["code"], body["param"]) == (
        type_name,
        code,
        error.details.get("param"),
    )
    assert rendered.headers.get(SHOULD_RETRY_HEADER) == retry_header
    assert rendered.headers.get("retry-after") == retry_after
    assert rendered.headers["content-type"] == "application/json"


def test_unsupported_endpoint_response() -> None:
    response = unsupported_endpoint_response()
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert json.loads(bytes(response.body))["error"] == {
        "message": "this endpoint is not part of the OpenAI-compatible profile v1",
        "type": "not_found_error",
        "param": None,
        "code": "unsupported_endpoint",
    }
    assert response.headers[SHOULD_RETRY_HEADER] == "false"


def test_openai_route_class_converts_validation_errors_to_envelope() -> None:
    probe = FastAPI()
    probe.router.route_class = OpenAIApiRoute

    @probe.get("/probe/{value}")
    async def probe_route(value: int) -> dict[str, int]:
        return {"value": value}

    with TestClient(probe) as client:
        response = client.get("/probe/not-an-int")
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "invalid_request"
    assert response.json()["error"]["param"] == "value"
    assert response.headers[SHOULD_RETRY_HEADER] == "false"


# ---------- 请求模型 ----------


def test_native_schemas_are_strict_and_forbid_extra() -> None:
    assert (
        ChatCompletionsIn.model_validate(
            {"alias": "chat", "messages": [{"role": "user", "content": "hi"}]}
        ).execution_mode
        == "sync"
    )
    for body in (
        {"alias": "chat", "messages": [{"role": "tool", "content": "hi"}]},
        {"alias": "chat", "messages": [{"role": "user", "content": "   "}]},
        {"alias": "chat", "messages": [], "tools": []},
        {"alias": "chat", "messages": [{"role": "user", "content": "hi"}], "temperature": "0.5"},
        {"alias": "chat", "messages": [{"role": "user", "content": "hi"}], "temperature": 2.5},
        {
            "alias": "chat",
            "messages": [{"role": "user", "content": "hi"}],
            "max_completion_tokens": 0,
        },
        {"alias": "chat", "messages": [{"role": "user", "content": "hi"}], "stop": []},
        {"alias": "chat", "messages": [{"role": "user", "content": "hi"}], "user": "x" * 256},
    ):
        with pytest.raises(ValidationError):
            ChatCompletionsIn.model_validate(body)
    assert ChatCompletionsIn.model_validate(
        {"alias": "chat", "messages": [{"role": "user", "content": "hi"}], "stop": ["END", "STOP"]}
    ).stop == ["END", "STOP"]
    with pytest.raises(ValidationError):
        CapabilitiesIn.model_validate(
            {
                **dict.fromkeys(CAPABILITY_NAMES, True),
                "chat": "yes",
            }
        )
    with pytest.raises(ValidationError):
        EmbeddingsIn.model_validate({"alias": "embed", "input": []})
    with pytest.raises(ValidationError):
        EmbeddingsIn.model_validate({"alias": "embed", "input": ["ok"] * 2049})
    assert (
        EmbeddingsIn.model_validate({"alias": "embed", "input": "hello"}).encoding_format == "float"
    )
    with pytest.raises(ValidationError):
        RerankIn.model_validate({"alias": "rank", "query": "q", "documents": ["a"], "top_n": 2})


def test_openai_schema_matrix() -> None:
    valid = OpenAIChatIn.model_validate(
        _openai_body(
            n=None,
            stream=False,
            response_format={"type": "text"},
            max_completion_tokens=16,
            temperature=1,
            stop="END",
            user="u",
        )
    )
    assert (valid.n, valid.stream, valid.max_completion_tokens, valid.temperature) == (
        None,
        False,
        16,
        1.0,
    )
    for extra in (
        {"n": 2},
        {"stream": True},
        {"stream_options": {"include_usage": True}},
        {"response_format": {"type": "json_object"}},
        {"tools": []},
        {"max_tokens": 5},
    ):
        with pytest.raises(ValidationError) as caught:
            OpenAIChatIn.model_validate(_openai_body(**extra))
        error = request_error(caught.value)
        assert isinstance(error, UnsupportedParameter) and error.code == "unsupported_parameter"
    for extra in (
        {"temperature": 3},
        {"max_completion_tokens": -1},
        {"messages": []},
        {"messages": [{"role": "user", "content": ""}]},
        {"messages": [{"role": "user", "content": "hi", "name": "x"}]},
    ):
        with pytest.raises(ValidationError) as caught:
            OpenAIChatIn.model_validate(_openai_body(**extra))
        assert request_error(caught.value).details["param"] is not None
    assert (
        OpenAIEmbeddingsIn.model_validate({"model": "embed", "input": ["a", "b"]}).encoding_format
        == "float"
    )
    for body in (
        {"model": "embed", "input": []},
        {"model": "embed", "input": [["a"]]},
        {"model": "embed", "input": "a", "dimensions": 0},
        {"model": "embed", "input": "a", "encoding_format": "hex"},
        {"model": "embed", "input": "a", "extra": 1},
    ):
        with pytest.raises(ValidationError):
            OpenAIEmbeddingsIn.model_validate(body)


def test_request_error_reports_first_field_with_bracket_path() -> None:
    with pytest.raises(ValidationError) as caught:
        OpenAIChatIn.model_validate(
            _openai_body(messages=[{"role": "user", "content": "hi", "name": "x"}])
        )
    error = request_error(caught.value)
    assert error.details == {"param": "messages[0].name"}
    assert error.code == "unsupported_parameter"
    assert error.detail == "request parameter is not supported by this profile"


def test_mcp_error_conversion_in_authenticator() -> None:
    with pytest.raises(mcp_errors.AuthenticationRequired):
        CallerScopeAuthenticator(key=KEY, clock=lambda: NOW_MOMENT).authenticate("bad")
    with pytest.raises(mcp_errors.CallerScopeUnavailable):
        CallerScopeAuthenticator.from_environment(lambda: NOW_MOMENT)


def test_validation_details_fall_back_for_empty_messages_and_reject_nul_and_non_finite() -> None:
    error = RequestValidationError(
        [{"loc": ("body", "alias"), "msg": "Value error, ", "type": "value_error", "input": "x"}]
    )
    assert api_errors.validation_details(error) == [
        {"code": "value_error", "message": "invalid value", "field": "alias"}
    ]
    for schema, body in (
        (ChatCompletionsIn, {"alias": "chat", "messages": [{"role": "user", "content": "x\x00"}]}),
        (
            ChatCompletionsIn,
            {
                "alias": "chat",
                "messages": [{"role": "user", "content": "x"}],
                "temperature": float("inf"),
            },
        ),
        (OpenAIChatIn, _openai_body(messages=[{"role": "user", "content": "x\x00"}])),
        (OpenAIChatIn, _openai_body(temperature=float("nan"))),
    ):
        with pytest.raises(ValidationError):
            schema.model_validate(body)


def test_package_exports_router_lazily_and_rejects_unknown_attributes() -> None:
    assert api_package.router is api_package.router
    missing = "missing_attribute"
    with pytest.raises(AttributeError):
        getattr(api_package, missing)
