"""原生入口（真实 FastAPI + PostgreSQL）：认证/授权、容器缺失、请求校验、注册表与同步调用。"""

from __future__ import annotations

import base64
import struct
from datetime import timedelta
from http import HTTPStatus
from typing import Any

import pytest
from fastapi import FastAPI
from model.sync.support import (
    ADMIN_BASE,
    CALLER_B,
    CHAT,
    CHAT_CAPABILITIES,
    EMBED,
    EMBED_CAPABILITIES,
    NOW,
    RERANK,
    SECRET_VALUE,
    Actor,
    AliasSpec,
    ApiHarness,
    EndpointSpec,
    RouteSpec,
    bearer_headers,
    build_harness,
    chat_body,
    close_harness,
    embed_body,
    headers,
    publish_chat,
    publish_route,
    register_endpoint,
    register_model,
    script_chat,
    script_embedding,
    script_rerank,
    token,
)

from ars.api import router

pytest_plugins = ["model.sync.support"]

PROBLEM = "application/problem+json"
SECOND_REVISION = 2
EMBED_DIMENSIONS = 3
CALLER_ONLY = frozenset({"model:caller"})


def test_missing_token_is_401_problem(harness: ApiHarness) -> None:
    response = harness.client.post(f"{ADMIN_BASE}/models", json={})
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.headers["content-type"].startswith(PROBLEM)
    body = response.json()
    assert body["code"] == "authentication_required"
    assert body["retryable"] is False and "retry_after_ms" not in body
    assert body["request_id"]


def test_invalid_and_expired_tokens_are_401(harness: ApiHarness) -> None:
    bad = harness.client.get(f"{ADMIN_BASE}/models", headers={"X-ARS-Caller-Scope": "garbage"})
    assert bad.status_code == HTTPStatus.UNAUTHORIZED
    expired = token(expires_at=NOW - timedelta(seconds=1))
    stale = harness.client.get(f"{ADMIN_BASE}/models", headers={"X-ARS-Caller-Scope": expired})
    assert stale.status_code == HTTPStatus.UNAUTHORIZED
    assert stale.json()["code"] == "authentication_required"


def test_scope_is_required_for_reads_and_writes(harness: ApiHarness) -> None:
    unrelated = headers(scopes=frozenset({"memory:caller"}))
    listing = harness.client.get(f"{ADMIN_BASE}/models", headers=unrelated)
    assert listing.status_code == HTTPStatus.FORBIDDEN
    assert listing.json()["code"] == "permission_denied"
    caller_only = headers(scopes=CALLER_ONLY)
    write = harness.client.post(
        f"{ADMIN_BASE}/models",
        headers={**caller_only, "Idempotency-Key": "forbidden-1"},
        json={
            "model_id": "m",
            "display_name": "m",
            "capabilities": CHAT_CAPABILITIES,
            "max_context_tokens": 10,
            "max_output_tokens": 10,
        },
    )
    assert write.status_code == HTTPStatus.FORBIDDEN
    assert write.json()["code"] == "permission_denied"


def test_path_caller_must_match_token(harness: ApiHarness) -> None:
    publish_chat(harness.client, Actor())
    other_path = f"/api/v1/callers/{CALLER_B}/models"
    response = harness.client.get(other_path, headers=headers())
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json()["code"] == "caller_scope_mismatch"


def test_hmac_key_missing_is_503(harness: ApiHarness, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARS_CALLER_SCOPE_HMAC_KEY", raising=False)
    del harness.app.state.model_caller_scope_authenticator
    response = harness.client.get(f"{ADMIN_BASE}/models", headers=headers())
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    body = response.json()
    assert body["code"] == "caller_scope_unavailable" and body["retryable"] is True


def test_services_container_missing_is_503(
    model_postgres: Any, background: Any, clean_model: None
) -> None:
    harness = build_harness(model_postgres)
    del harness.app.state.model_services
    background.add(lambda: close_harness(harness))
    response = harness.client.get(f"{ADMIN_BASE}/models", headers=headers())
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["code"] == "model_unavailable"


def test_idempotency_key_required_and_validated(harness: ApiHarness) -> None:
    publish_chat(harness.client, Actor())
    missing = harness.client.post(CHAT, headers=headers(), json=chat_body())
    assert missing.status_code == HTTPStatus.BAD_REQUEST
    assert missing.json()["code"] == "idempotency_key_required"
    malformed = harness.client.post(
        CHAT, headers=headers(idempotency_key="has space"), json=chat_body()
    )
    assert malformed.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    body = malformed.json()
    assert body["code"] == "invalid_request"
    assert body["details"][0]["field"] == "idempotency_key"
    assert harness.upstream.count() == 0


def test_request_id_is_echoed_and_unknown_fields_are_422(harness: ApiHarness) -> None:
    response = harness.client.post(
        f"{ADMIN_BASE}/models",
        headers={**headers(), "Idempotency-Key": "unknown-field", "X-Request-Id": "req-77"},
        json={
            "model_id": "m",
            "display_name": "m",
            "capabilities": CHAT_CAPABILITIES,
            "max_context_tokens": 1,
            "max_output_tokens": 1,
            "tools": [],
        },
    )
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    body = response.json()
    assert body["request_id"] == "req-77" and body["code"] == "invalid_request"
    assert body["details"][0]["field"] == "tools"


def test_register_endpoint_hides_secret_and_requires_https(harness: ApiHarness) -> None:
    actor = Actor()
    assert (
        register_model(harness.client, actor, model_id="m-hide").status_code == HTTPStatus.CREATED
    )
    view = register_endpoint(
        harness.client,
        actor,
        EndpointSpec(
            "e-hide", "m-hide", "upstream", "https://secret.example.test/v1", "env:D07_UPSTREAM_KEY"
        ),
    )
    assert view.status_code == HTTPStatus.CREATED
    assert set(view.json()) == {
        "endpoint_id",
        "model_id",
        "provider_id",
        "provider_model_id",
        "data_region",
    }
    assert "secret.example.test" not in view.text and SECRET_VALUE not in view.text
    assert "secret_ref" not in view.text


def test_publish_route_revisions_increase_and_list_reflects_current(harness: ApiHarness) -> None:
    actor = Actor()
    publish_chat(harness.client, actor, AliasSpec())
    second = publish_route(
        harness.client,
        actor,
        RouteSpec(alias="chat", model_id="m-chat", candidates=(("e-chat", 1),)),
    )
    assert second.status_code == HTTPStatus.CREATED
    body = second.json()
    assert body["revision"] == SECOND_REVISION and body["candidates"] == [
        {"endpoint_id": "e-chat", "weight": 1}
    ]
    assert body["policy"] == {"allow_failover": True, "data_region": "us"}
    assert body["published_at"].endswith("Z")
    listed = harness.client.get(f"{ADMIN_BASE}/models", headers=headers(scopes=CALLER_ONLY))
    assert listed.status_code == HTTPStatus.OK
    assert listed.json()["object"] == "list"
    assert listed.json()["data"][0]["route_revision"] == SECOND_REVISION
    capabilities = harness.client.get(f"{ADMIN_BASE}/models/chat/capabilities", headers=headers())
    assert capabilities.json()["limits"] == {"max_context_tokens": 4096, "max_output_tokens": 512}


def test_chat_alias_not_found_is_404_problem(harness: ApiHarness) -> None:
    response = harness.client.post(
        CHAT, headers=headers(idempotency_key="missing-alias"), json=chat_body(alias="nope")
    )
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert response.json()["code"] == "alias_not_found"


def test_embeddings_float_and_base64_encodings(harness: ApiHarness) -> None:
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
        EMBED,
        headers=headers(idempotency_key="enc-float"),
        json=embed_body(encoding_format="float"),
    )
    assert floats.status_code == HTTPStatus.OK, floats.text
    assert floats.json()["data"] == [{"index": 0, "embedding": [0.25, -0.5, 1.0]}]
    assert (
        floats.json()["dimensions"] == EMBED_DIMENSIONS
        and floats.json()["encoding_format"] == "float"
    )
    encoded = harness.client.post(
        EMBED, headers=headers(idempotency_key="enc-b64"), json=embed_body(encoding_format="base64")
    )
    assert encoded.status_code == HTTPStatus.OK, encoded.text
    raw = base64.b64decode(encoded.json()["data"][0]["embedding"])
    assert struct.unpack("<3f", raw) == (0.25, -0.5, 1.0)
    assert encoded.json()["encoding_format"] == "base64"


def test_rerank_validates_top_n_and_returns_sorted_results(harness: ApiHarness) -> None:
    publish_chat(
        harness.client,
        Actor(),
        AliasSpec(
            alias="rank",
            model_id="m-rank",
            endpoint_id="e-rank",
            provider_model_id="upstream-rank",
            capabilities={**CHAT_CAPABILITIES, "chat": False, "rerank": True},
        ),
    )
    script_rerank(harness.upstream)
    invalid = harness.client.post(
        RERANK,
        headers=headers(idempotency_key="rank-bad"),
        json={"alias": "rank", "query": "q", "documents": ["a"], "top_n": 2},
    )
    assert invalid.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    valid = harness.client.post(
        RERANK,
        headers=headers(idempotency_key="rank-ok"),
        json={"alias": "rank", "query": "q", "documents": ["a", "b"]},
    )
    assert valid.status_code == HTTPStatus.OK, valid.text
    assert valid.json()["results"] == [
        {"index": 1, "relevance_score": 0.9},
        {"index": 0, "relevance_score": 0.1},
    ]
    assert valid.json()["usage"]["status"] == "known"


def test_openapi_lists_only_registered_endpoints() -> None:
    app = FastAPI()
    app.include_router(router)
    paths = set(app.openapi()["paths"])
    assert {
        "/api/v1/callers/{caller_id}/model-chat-completions",
        "/api/v1/callers/{caller_id}/model-embeddings",
        "/api/v1/callers/{caller_id}/model-rerank",
        "/api/v1/callers/{caller_id}/models",
        "/api/v1/callers/{caller_id}/models/{alias}/capabilities",
        "/api/v1/callers/{caller_id}/models/{alias}/route-revisions",
        "/api/v1/callers/{caller_id}/model-endpoints",
        "/openai/v1/chat/completions",
        "/openai/v1/embeddings",
        "/openai/v1/models",
    } <= paths
    assert not any("model-responses" in path or "model-batches" in path for path in paths)
    assert not any("openai/v1/responses" in path or "openai/v1/rerank" in path for path in paths)


def test_bearer_token_is_not_accepted_on_native_paths(harness: ApiHarness) -> None:
    response = harness.client.get(f"{ADMIN_BASE}/models", headers=bearer_headers())
    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_environment_authenticator_is_built_once_from_env(
    model_postgres: Any, background: Any, clean_model: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", "z" * 32)
    monkeypatch.setenv("D07_UPSTREAM_KEY", "test-upstream-secret")
    harness = build_harness(model_postgres)
    del harness.app.state.model_caller_scope_authenticator
    background.add(lambda: close_harness(harness))
    denied = harness.client.get(f"{ADMIN_BASE}/models", headers=headers())
    assert denied.status_code == HTTPStatus.UNAUTHORIZED
    assert harness.app.state.model_caller_scope_authenticator is not None
    assert denied.json()["request_id"] != ""


def test_chat_accepts_stop_as_string_and_list(harness: ApiHarness) -> None:
    publish_chat(harness.client, Actor(), AliasSpec())
    script_chat(harness.upstream)
    for index, stop in enumerate(("END", ["END", "STOP"])):
        response = harness.client.post(
            CHAT, headers=headers(idempotency_key=f"stop-{index}"), json=chat_body(stop=stop)
        )
        assert response.status_code == HTTPStatus.OK, response.text
    sent = [item.json["stop"] for item in harness.upstream.requests]
    assert sent == [["END"], ["END", "STOP"]]
