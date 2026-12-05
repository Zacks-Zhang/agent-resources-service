"""OpenAI-compatible profile v1（真实 FastAPI 入口）：认证、字段矩阵、usage、幂等、未开放端点。"""

from __future__ import annotations

import base64
import struct
from http import HTTPStatus
from typing import Any

import pytest
from model.sync.support import (
    CALLER_B,
    EMBED_CAPABILITIES,
    OPENAI_CHAT,
    OPENAI_EMBED,
    Actor,
    AliasSpec,
    ApiHarness,
    admission_config,
    bearer_headers,
    build_harness,
    caller_rate_limit,
    chat_response,
    close_harness,
    embedding_response,
    headers,
    openai_chat_body,
    publish_chat,
    script_chat,
    script_embedding,
    token,
)

pytest_plugins = ["model.sync.support"]

CALLER_ONLY = frozenset({"model:caller"})
BODY_BYTES = 1024 * 1024
EMBED_DIMENSIONS = 3
MAX_OUTPUT_TOKENS = 512
TWO_CALLS = 2


def _publish_chat(harness: ApiHarness, **overrides: Any) -> None:
    publish_chat(harness.client, Actor(), AliasSpec(**overrides))
    script_chat(harness.upstream)


def _post(
    harness: ApiHarness,
    body: object,
    *,
    auth: str = "bearer",
    key: str | None = None,
    content: bytes | None = None,
) -> Any:
    selected = (
        bearer_headers(idempotency_key=key)
        if auth == "bearer"
        else headers(scopes=CALLER_ONLY, idempotency_key=key)
    )
    if content is not None:
        return harness.client.post(
            OPENAI_CHAT, headers={**selected, "content-type": "application/json"}, content=content
        )
    return harness.client.post(OPENAI_CHAT, headers=selected, json=body)


def test_bearer_and_scope_header_both_authenticate(harness: ApiHarness) -> None:
    _publish_chat(harness)
    via_bearer = _post(harness, openai_chat_body())
    via_header = _post(harness, openai_chat_body(), auth="scope")
    assert via_bearer.status_code == via_header.status_code == HTTPStatus.OK
    body = via_bearer.json()
    assert body["id"].startswith("chatcmpl-") and len(body["id"]) == len("chatcmpl-") + 32
    assert body["object"] == "chat.completion" and body["model"] == "chat"
    assert isinstance(body["created"], int)
    assert body["usage"] == {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
    assert via_header.json()["choices"] == body["choices"]


@pytest.mark.parametrize(
    "auth_headers",
    [
        {},
        {"Authorization": "Bearer garbage"},
        {"Authorization": "Basic abc"},
        {"Authorization": "Bearer"},
        {"Authorization": "Token abc"},
    ],
)
def test_missing_or_malformed_credentials_are_401_envelope(
    harness: ApiHarness, auth_headers: dict[str, str]
) -> None:
    response = harness.client.get("/openai/v1/models", headers=auth_headers)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    error = response.json()["error"]
    assert error["type"] == "authentication_error" and error["code"] == "authentication_required"
    assert response.headers["x-should-retry"] == "false"


def test_scope_shortage_is_403_and_key_service_failure_is_503(
    harness: ApiHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = headers(scopes=frozenset({"memory:caller"}))
    forbidden = harness.client.get("/openai/v1/models", headers=unrelated)
    assert forbidden.status_code == HTTPStatus.FORBIDDEN
    assert forbidden.json()["error"] == {
        "message": "caller is not allowed to perform this model operation",
        "type": "permission_error",
        "param": None,
        "code": "permission_denied",
    }
    monkeypatch.delenv("ARS_CALLER_SCOPE_HMAC_KEY", raising=False)
    del harness.app.state.model_caller_scope_authenticator
    unavailable = harness.client.get(
        "/openai/v1/models", headers={"Authorization": f"Bearer {token()}"}
    )
    assert unavailable.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    error = unavailable.json()["error"]
    assert (error["type"], error["code"]) == ("server_error", "caller_scope_unavailable")
    assert unavailable.headers["x-should-retry"] == "false"


def test_unknown_fields_are_400_unsupported_parameter(harness: ApiHarness) -> None:
    _publish_chat(harness)
    for field, value in (
        ("tools", []),
        ("max_tokens", 5),
        ("stream_options", {"include_usage": True}),
        ("seed", 1),
    ):
        response = _post(harness, openai_chat_body(**{field: value}))
        assert response.status_code == HTTPStatus.BAD_REQUEST, field
        error = response.json()["error"]
        assert error == {
            "message": "request parameter is not supported by this profile",
            "type": "invalid_request_error",
            "param": field,
            "code": "unsupported_parameter",
        }
        assert response.headers["x-should-retry"] == "false"
    nested = _post(
        harness, openai_chat_body(messages=[{"role": "user", "content": "hi", "name": "bob"}])
    )
    assert nested.json()["error"]["param"] == "messages[0].name"
    assert harness.upstream.count() == 0


INVALID_CASES = [
    ("temperature", 2.5, "temperature"),
    ("top_p", 1.5, "top_p"),
    ("frequency_penalty", -3, "frequency_penalty"),
    ("presence_penalty", 3, "presence_penalty"),
    ("max_completion_tokens", 0, "max_completion_tokens"),
    ("max_completion_tokens", "16", "max_completion_tokens"),
    ("messages", [], "messages"),
    ("messages", [{"role": "tool", "content": "x"}], "messages[0].role"),
    ("messages", [{"role": "user", "content": ""}], "messages[0].content"),
    ("messages", [{"role": "user", "content": ["part"]}], "messages[0].content"),
    ("stop", [], "stop"),
    ("stop", ["a", "b", "c", "d", "e"], "stop"),
    ("model", "", "model"),
]


@pytest.mark.parametrize("case", [pytest.param(case) for case in INVALID_CASES])
def test_type_and_range_errors_are_400_invalid_request(
    harness: ApiHarness, case: tuple[str, object, str]
) -> None:
    field, value, expected_param = case
    _publish_chat(harness)
    response = _post(harness, openai_chat_body(**{field: value}))
    assert response.status_code == HTTPStatus.BAD_REQUEST, (field, value)
    error = response.json()["error"]
    assert error["code"] == "invalid_request" and error["type"] == "invalid_request_error"
    assert error["param"] == expected_param
    assert harness.upstream.count() == 0


def test_optional_fields_are_forwarded(harness: ApiHarness) -> None:
    _publish_chat(harness)
    body = openai_chat_body(
        n=None,
        stream=False,
        response_format={"type": "text"},
        temperature=0,
        top_p=1,
        frequency_penalty=-2,
        presence_penalty=2,
        stop=["END"],
        user="audit-me",
        max_completion_tokens=MAX_OUTPUT_TOKENS,
    )
    response = _post(harness, body)
    assert response.status_code == HTTPStatus.OK, response.text
    assert (
        harness.upstream.last("/v1/chat/completions").json["max_completion_tokens"]
        == MAX_OUTPUT_TOKENS
    )


def test_max_completion_tokens_above_alias_limit_is_400(harness: ApiHarness) -> None:
    _publish_chat(harness)
    response = _post(harness, openai_chat_body(max_completion_tokens=MAX_OUTPUT_TOKENS + 1))
    assert response.status_code == HTTPStatus.BAD_REQUEST, response.text
    error = response.json()["error"]
    assert error["code"] == "invalid_request" and "max_completion_tokens" in error["message"]
    assert harness.upstream.count() == 0


def test_unknown_alias_is_404_model_not_found(harness: ApiHarness) -> None:
    response = _post(harness, openai_chat_body(model="nope"))
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert response.json()["error"]["code"] == "model_not_found"
    assert response.json()["error"]["type"] == "not_found_error"


@pytest.mark.parametrize(
    "raw",
    [
        b"{not json",
        b"[1, 2]",
        b'{"model": "chat", "model": "chat", "messages": []}',
        b'{"model": "chat", "messages": [{"role": "user", "content": NaN}]}',
        b'{"model": "chat", "messages": ',
        b"\xff\xfe",
    ],
)
def test_malformed_json_objects_are_400(harness: ApiHarness, raw: bytes) -> None:
    response = _post(harness, None, content=raw)
    assert response.status_code == HTTPStatus.BAD_REQUEST, raw
    assert response.json()["error"]["code"] == "invalid_request"


def test_body_over_one_mib_is_413(harness: ApiHarness) -> None:
    padding = "x" * BODY_BYTES
    response = _post(harness, openai_chat_body(user=padding))
    assert response.status_code == HTTPStatus.REQUEST_ENTITY_TOO_LARGE
    error = response.json()["error"]
    assert error["code"] == "request_too_large" and error["type"] == "invalid_request_error"
    assert response.headers["x-should-retry"] == "false"
    declared = harness.client.post(
        OPENAI_CHAT,
        headers={**bearer_headers(), "content-length": str(BODY_BYTES + 1)},
        content=b"{}",
    )
    assert declared.status_code == HTTPStatus.REQUEST_ENTITY_TOO_LARGE


def test_embeddings_float_base64_and_dimensions(harness: ApiHarness) -> None:
    publish_chat(
        harness.client,
        Actor(),
        AliasSpec(
            alias="embed",
            model_id="m-embed",
            endpoint_id="e-embed",
            provider_model_id="upstream-embed",
            capabilities=EMBED_CAPABILITIES,
        ),
    )
    script_embedding(harness.upstream)
    floats = harness.client.post(
        OPENAI_EMBED, headers=bearer_headers(), json={"model": "embed", "input": ["hello", "world"]}
    )
    assert floats.status_code == HTTPStatus.BAD_GATEWAY, (
        floats.text
    )  # 假上游只返回 1 条向量 → invalid_response
    script_embedding(
        harness.upstream,
        {
            **embedding_response(),
            "data": [
                {"index": 0, "embedding": [0.25, -0.5, 1.0]},
                {"index": 1, "embedding": [2.0, 4.0, 8.0]},
            ],
        },
    )
    floats = harness.client.post(
        OPENAI_EMBED, headers=bearer_headers(), json={"model": "embed", "input": ["hello", "world"]}
    )
    assert floats.status_code == HTTPStatus.OK, floats.text
    assert floats.json() == {
        "object": "list",
        "model": "embed",
        "usage": {"prompt_tokens": 2, "total_tokens": 2},
        "data": [
            {"index": 0, "object": "embedding", "embedding": [0.25, -0.5, 1.0]},
            {"index": 1, "object": "embedding", "embedding": [2.0, 4.0, 8.0]},
        ],
    }
    script_embedding(harness.upstream)
    encoded = harness.client.post(
        OPENAI_EMBED,
        headers=bearer_headers(),
        json={"model": "embed", "input": "hello", "encoding_format": "base64"},
    )
    assert encoded.status_code == HTTPStatus.OK, encoded.text
    raw = base64.b64decode(encoded.json()["data"][0]["embedding"])
    assert struct.unpack("<3f", raw) == (0.25, -0.5, 1.0)
    assert len(raw) == EMBED_DIMENSIONS * 4
    rejected = harness.client.post(
        OPENAI_EMBED,
        headers=bearer_headers(),
        json={"model": "embed", "input": "hello", "dimensions": EMBED_DIMENSIONS},
    )
    assert rejected.status_code == HTTPStatus.BAD_REQUEST
    assert rejected.json()["error"]["code"] == "unsupported_dimensions"


def test_chat_usage_unknown_is_omitted(harness: ApiHarness) -> None:
    _publish_chat(harness)
    script_chat(harness.upstream, chat_response(usage=None))
    response = _post(harness, openai_chat_body())
    assert response.status_code == HTTPStatus.OK
    assert "usage" not in response.json()
    assert "_tokens" not in response.text


def test_embeddings_usage_unknown_is_502(harness: ApiHarness) -> None:
    publish_chat(
        harness.client,
        Actor(),
        AliasSpec(
            alias="embed",
            model_id="m-embed",
            endpoint_id="e-embed",
            provider_model_id="upstream-embed",
            capabilities=EMBED_CAPABILITIES,
        ),
    )
    script_embedding(harness.upstream, embedding_response(usage=None))
    response = harness.client.post(
        OPENAI_EMBED, headers=bearer_headers(), json={"model": "embed", "input": "hello"}
    )
    assert response.status_code == HTTPStatus.BAD_GATEWAY
    assert response.json()["error"]["code"] == "usage_unavailable"
    assert response.headers["x-should-retry"] == "false"


def test_idempotency_replays_bytes_and_conflicts(harness: ApiHarness) -> None:
    _publish_chat(harness)
    first = _post(harness, openai_chat_body(), key="openai-k1")
    replay = _post(harness, openai_chat_body(), key="openai-k1")
    assert first.status_code == replay.status_code == HTTPStatus.OK
    assert first.content == replay.content
    assert harness.upstream.count() == 1
    conflict = _post(harness, openai_chat_body(temperature=0.5), key="openai-k1")
    assert conflict.status_code == HTTPStatus.CONFLICT
    assert conflict.json()["error"]["code"] == "idempotency_key_conflict"
    assert conflict.headers["x-should-retry"] == "false"
    assert harness.upstream.count() == 1
    bad_key = _post(harness, openai_chat_body(), key="has space")
    assert bad_key.status_code == HTTPStatus.BAD_REQUEST
    assert bad_key.json()["error"]["code"] == "invalid_request"


def test_without_key_every_request_calls_upstream(harness: ApiHarness) -> None:
    _publish_chat(harness)
    assert _post(harness, openai_chat_body()).status_code == HTTPStatus.OK
    assert _post(harness, openai_chat_body()).status_code == HTTPStatus.OK
    assert harness.upstream.count() == TWO_CALLS


def test_models_union_profiles_and_created(harness: ApiHarness) -> None:
    _publish_chat(harness)
    publish_chat(
        harness.client,
        Actor(),
        AliasSpec(
            alias="embed",
            model_id="m-embed",
            endpoint_id="e-embed",
            provider_model_id="upstream-embed",
            capabilities=EMBED_CAPABILITIES,
        ),
    )
    union = harness.client.get("/openai/v1/models", headers=bearer_headers())
    assert union.status_code == HTTPStatus.OK
    data = union.json()["data"]
    assert union.json()["object"] == "list"
    assert sorted(item["id"] for item in data) == ["chat", "embed"]
    assert all(set(item) == {"id", "object", "created", "owned_by"} for item in data)
    assert all(isinstance(item["created"], int) for item in data)
    only_chat = harness.client.get(
        "/openai/v1/models", params={"profile": "chat_completions"}, headers=bearer_headers()
    )
    assert [item["id"] for item in only_chat.json()["data"]] == ["chat"]
    unsupported = harness.client.get(
        "/openai/v1/models", params={"profile": "responses"}, headers=bearer_headers()
    )
    assert unsupported.status_code == HTTPStatus.BAD_REQUEST
    assert unsupported.json()["error"]["code"] == "unsupported_profile"
    assert unsupported.headers["x-should-retry"] == "false"
    other_caller = harness.client.get(
        "/openai/v1/models", headers=bearer_headers(caller_id="caller-b")
    )
    assert other_caller.json()["data"] == []


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/openai/v1/responses"),
        ("POST", "/openai/v1/rerank"),
        ("POST", "/openai/v1/completions"),
        ("POST", "/openai/v1/moderations"),
        ("GET", "/openai/v1/models/chat"),
        ("GET", "/openai/v1/files"),
        ("DELETE", "/openai/v1/models/chat"),
    ],
)
def test_unlisted_endpoints_are_404_unsupported(
    harness: ApiHarness, method: str, path: str
) -> None:
    response = harness.client.request(method, path, headers=bearer_headers(), json={})
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert response.json()["error"]["code"] == "unsupported_endpoint"
    assert response.headers["x-should-retry"] == "false"


@pytest.fixture
def limited_harness(
    clean_model: None, model_postgres: Any, background: Any, monkeypatch: pytest.MonkeyPatch
) -> ApiHarness:
    monkeypatch.setenv("D07_UPSTREAM_KEY", "test-upstream-secret")
    harness = build_harness(
        model_postgres, config=admission_config(rate_limits=caller_rate_limit(1))
    )
    background.add(lambda: close_harness(harness))
    return harness


def test_rate_limit_is_429_with_retry_after_and_retryable(limited_harness: ApiHarness) -> None:
    publish_chat(limited_harness.client, Actor(), AliasSpec())
    script_chat(limited_harness.upstream)
    first = _post(limited_harness, openai_chat_body())
    assert first.status_code == HTTPStatus.OK, first.text
    second = _post(limited_harness, openai_chat_body())
    assert second.status_code == HTTPStatus.TOO_MANY_REQUESTS, second.text
    error = second.json()["error"]
    assert error == {
        "message": "model invocation quota exceeded",
        "type": "rate_limit_error",
        "param": None,
        "code": "rate_limit_exceeded",
    }
    assert second.headers["retry-after"].isdigit()
    assert "x-should-retry" not in second.headers
    assert limited_harness.upstream.count() == 1


def test_chunked_body_over_one_mib_is_413(harness: ApiHarness) -> None:
    def chunks() -> Any:
        yield b'{"model": "chat", "user": "'
        yield b"x" * BODY_BYTES
        yield b'"}'

    response = harness.client.post(OPENAI_CHAT, headers=bearer_headers(), content=chunks())
    assert response.status_code == HTTPStatus.REQUEST_ENTITY_TOO_LARGE
    assert response.json()["error"]["code"] == "request_too_large"


def test_embeddings_field_errors_and_stop_list(harness: ApiHarness) -> None:
    _publish_chat(harness)
    for stop in ("END", ["END", "STOP"]):
        stopped = _post(harness, openai_chat_body(stop=stop))
        assert stopped.status_code == HTTPStatus.OK, stopped.text
    assert [item.json["stop"] for item in harness.upstream.requests] == [["END"], ["END", "STOP"]]
    invalid = harness.client.post(
        OPENAI_EMBED, headers=bearer_headers(), json={"model": "embed", "input": []}
    )
    assert invalid.status_code == HTTPStatus.BAD_REQUEST
    assert invalid.json()["error"]["param"] == "input"


REJECTED_CHAT_FIELDS = {
    "metadata": {"key": "value"},
    "service_tier": "auto",
    "modalities": ["text"],
    "verbosity": "low",
    "reasoning_effort": "low",
    "web_search_options": {},
    "audio": {"voice": "alloy", "format": "wav"},
    "store": False,
    "moderation": False,
    "logit_bias": {"50256": -100},
    "logprobs": False,
    "top_logprobs": 1,
    "max_tokens": 5,
    "prediction": {"type": "content", "content": "x"},
    "seed": 1,
    "tools": [],
    "tool_choice": "auto",
    "parallel_tool_calls": False,
    "function_call": "none",
    "functions": [],
    "prompt_cache_key": "cache-key",
    "prompt_cache_retention": "24h",
    "prompt_cache_options": {"retain": True},
    "safety_identifier": "user-123",
}
REJECTED_EMBEDDING_FIELDS = {
    "metadata": {"key": "value"},
    "service_tier": "auto",
    "input_type": "query",
    "normalize": True,
    "truncate": "end",
}


@pytest.mark.parametrize("field", sorted(REJECTED_CHAT_FIELDS))
def test_chat_frozen_matrix_rejects_each_unlisted_field_over_http(
    harness: ApiHarness, field: str
) -> None:
    _publish_chat(harness)
    response = _post(harness, openai_chat_body(**{field: REJECTED_CHAT_FIELDS[field]}))
    assert response.status_code == HTTPStatus.BAD_REQUEST, field
    error = response.json()["error"]
    assert (error["type"], error["code"], error["param"]) == (
        "invalid_request_error",
        "unsupported_parameter",
        field,
    )
    assert response.headers["x-should-retry"] == "false"
    assert harness.upstream.count() == 0


@pytest.mark.parametrize("field", sorted(REJECTED_EMBEDDING_FIELDS))
def test_embeddings_frozen_matrix_rejects_each_unlisted_field_over_http(
    harness: ApiHarness, field: str
) -> None:
    publish_chat(
        harness.client,
        Actor(),
        AliasSpec(
            alias="embed",
            model_id="m-embed",
            endpoint_id="e-embed",
            provider_model_id="upstream-embed",
            capabilities=EMBED_CAPABILITIES,
        ),
    )
    body = {"model": "embed", "input": "hello", field: REJECTED_EMBEDDING_FIELDS[field]}
    response = harness.client.post(OPENAI_EMBED, headers=bearer_headers(), json=body)
    assert response.status_code == HTTPStatus.BAD_REQUEST, field
    error = response.json()["error"]
    assert (error["type"], error["code"], error["param"]) == (
        "invalid_request_error",
        "unsupported_parameter",
        field,
    )
    assert response.headers["x-should-retry"] == "false"
    assert harness.upstream.count() == 0


def test_stream_true_is_rejected_over_http(harness: ApiHarness) -> None:
    _publish_chat(harness)
    response = _post(harness, openai_chat_body(stream=True))
    assert response.status_code == HTTPStatus.BAD_REQUEST
    error = response.json()["error"]
    assert (error["code"], error["param"]) == ("unsupported_parameter", "stream")
    assert response.headers["x-should-retry"] == "false"
    assert harness.upstream.count() == 0


def test_caller_header_or_body_cannot_switch_caller(harness: ApiHarness) -> None:
    other = AliasSpec(
        alias="b-only", model_id="m-b-only", endpoint_id="e-b-only", provider_model_id="upstream-b"
    )
    publish_chat(harness.client, Actor(caller_id=CALLER_B), other)
    script_chat(harness.upstream)
    switched = harness.client.post(
        OPENAI_CHAT,
        headers={**bearer_headers(), "X-Caller-Id": CALLER_B},
        json=openai_chat_body(model="b-only"),
    )
    assert switched.status_code == HTTPStatus.NOT_FOUND
    assert switched.json()["error"]["code"] == "model_not_found"
    in_body = _post(harness, openai_chat_body(model="b-only", caller_id=CALLER_B))
    assert in_body.status_code == HTTPStatus.BAD_REQUEST
    assert in_body.json()["error"]["param"] == "caller_id"
    listing = harness.client.get(
        "/openai/v1/models", headers={**bearer_headers(), "X-Caller-Id": CALLER_B}
    )
    assert listing.status_code == HTTPStatus.OK
    assert listing.json()["data"] == []
    assert harness.upstream.count() == 0
