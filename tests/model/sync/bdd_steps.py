"""features/model/model_registry_sync.feature 的步骤：真实 PostgreSQL + 真实应用服务 + 真实入口。"""

from __future__ import annotations

import asyncio
import json
from http import HTTPStatus
from typing import Any

import httpx
import pytest
from model.sync.runtime import ModelPostgres
from model.sync.support import (
    ADMIN,
    ADMIN_BASE,
    BASE_URL,
    CALLER_A,
    CALLER_B,
    CHAT,
    CHAT_CAPABILITIES,
    EMBED,
    EMBED_CAPABILITIES,
    OPENAI_CHAT,
    OPENAI_EMBED,
    RANK_CAPABILITIES,
    RERANK,
    SECOND_BASE_URL,
    SECOND_HOST,
    Actor,
    AliasSpec,
    ApiHarness,
    EndpointSpec,
    RouteSpec,
    admission_config,
    bearer_headers,
    build_harness,
    caller_rate_limit,
    chat_body,
    chat_response,
    close_harness,
    count_rows,
    embed_body,
    embedding_response,
    headers,
    openai_chat_body,
    publish_chat,
    publish_route,
    read_events,
    register_endpoint,
    register_model,
    script_chat,
    script_embedding,
    script_rerank,
)
from model.sync.upstream import CHAT_PATH, FakeUpstream, ScriptedResponse
from pytest_bdd import given, then, when
from sqlalchemy import text

from ars.domains.model.infrastructure.events import PostgresEventOutbox
from ars.domains.model.infrastructure.invocation_repository import (
    PostgresInvocationRepository,
)

FORBIDDEN_KEYS = {
    "messages",
    "input",
    "query",
    "documents",
    "content",
    "embedding",
    "secret",
    "token",
    "authorization",
    "base_url",
}
MODEL_CHAT_A = "m-chat-a"
MODEL_CHAT_B = "m-chat-b"
UPSTREAM_SECRET = "sk-leak-probe-7c1d"
SECOND_KEY = "D07_SECOND_KEY"
FAIL_OVER_TIMEOUT_SECONDS = 1.0


@pytest.fixture
def world(
    clean_model: None,
    model_postgres: ModelPostgres,
    background: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    monkeypatch.setenv("D07_UPSTREAM_KEY", "test-upstream-secret")
    monkeypatch.setenv("UPSTREAM_KEY", UPSTREAM_SECRET)
    monkeypatch.setenv(SECOND_KEY, "test-upstream-secret")
    return {"postgres": model_postgres, "background": background, "harness": None}


def _harness(world: dict[str, Any], **options: Any) -> ApiHarness:
    """首次使用时按该步骤给出的选项装配；后续步骤复用同一套服务与上游。"""

    if world["harness"] is None:
        harness = build_harness(world["postgres"], **options)
        world["background"].add(lambda: _close(harness))
        world["harness"] = harness
    return world["harness"]


async def _close(harness: ApiHarness) -> None:
    await close_harness(harness)


def _admin(caller_id: str = CALLER_A) -> Actor:
    return Actor(caller_id=caller_id)


def _path(caller_id: str, suffix: str) -> str:
    return f"/api/v1/callers/{caller_id}{suffix}"


def _publish(world: dict[str, Any], spec: AliasSpec, *, caller_id: str = CALLER_A) -> None:
    publish_chat(_harness(world).client, _admin(caller_id), spec)


def _post_chat(world: dict[str, Any], key: str) -> httpx.Response:
    return _harness(world).client.post(CHAT, headers=headers(idempotency_key=key), json=chat_body())


def _publish_two_candidates(world: dict[str, Any], *, allow_failover: bool) -> None:
    """第一个候选指向 secondary 假上游，第二个候选指向默认假上游。"""

    secondary = FakeUpstream().start()
    world["secondary"] = secondary
    world["background"].add(lambda: _stop(secondary))
    harness = _harness(
        world,
        timeout_seconds=FAIL_OVER_TIMEOUT_SECONDS,
        extra_upstreams={SECOND_HOST: secondary},
    )
    script_chat(secondary)
    script_chat(harness.upstream, chat_response(model="upstream-second"))
    admin = _admin()
    assert (
        register_model(harness.client, admin, model_id="m-chat").status_code == HTTPStatus.CREATED
    )
    for spec in (
        EndpointSpec("e-first", "m-chat", "upstream-first", SECOND_BASE_URL, f"env:{SECOND_KEY}"),
        EndpointSpec("e-second", "m-chat", "upstream-second"),
    ):
        assert register_endpoint(harness.client, admin, spec).status_code == HTTPStatus.CREATED
    route = RouteSpec(
        alias="chat",
        model_id="m-chat",
        candidates=(("e-first", 1), ("e-second", 1)),
        allow_failover=allow_failover,
    )
    response = publish_route(harness.client, admin, route)
    assert response.status_code == HTTPStatus.CREATED, response.text


async def _stop(server: FakeUpstream) -> None:
    server.stop()


@given('caller A 与 caller B 各自发布了同名 alias "chat" 指向不同模型')
def two_callers_publish_chat(world: dict[str, Any]) -> None:
    _publish(world, AliasSpec(alias="chat", model_id=MODEL_CHAT_A))
    other = AliasSpec(alias="chat", model_id=MODEL_CHAT_B, endpoint_id="e-chat-b")
    _publish(world, other, caller_id=CALLER_B)


@given('caller A 已发布 alias "chat" 的 route revision 1')
def caller_a_published_chat(world: dict[str, Any]) -> None:
    _publish(world, AliasSpec())
    script_chat(_harness(world).upstream)


@given('caller A 已发布 alias "chat" 的 route revision 1 并指向一个可用上游')
def caller_a_published_chat_with_upstream(world: dict[str, Any]) -> None:
    caller_a_published_chat(world)


@given('caller A 已发布 alias "chat" 的 route revision 1 且上游不返回 usage')
def caller_a_published_chat_without_usage(world: dict[str, Any]) -> None:
    caller_a_published_chat(world)
    script_chat(_harness(world).upstream, chat_response(usage=None))


@given('caller A 已发布 alias "embed" 的 route revision 1 且上游不返回 usage')
def caller_a_published_embed_without_usage(world: dict[str, Any]) -> None:
    _publish(
        world,
        AliasSpec(
            alias="embed",
            model_id="m-embed",
            endpoint_id="e-embed",
            provider_model_id="upstream-embed",
            capabilities=EMBED_CAPABILITIES,
        ),
    )
    script_embedding(_harness(world).upstream, embedding_response(usage=None))


@given('caller A 已发布满足 chat profile 的 alias "chat"')
def caller_a_published_chat_profile(world: dict[str, Any]) -> None:
    caller_a_published_chat(world)


@given('caller A 已使用 Idempotency-Key "k1" 调用过 chat completions')
def caller_a_used_key_k1(world: dict[str, Any]) -> None:
    caller_a_published_chat_with_upstream(world)
    first = _post_chat(world, "k1")
    assert first.status_code == HTTPStatus.OK, first.text


@given('caller A 的 alias "chat" 有两个候选端点且策略允许故障转移')
def two_candidates_failover_allowed(world: dict[str, Any]) -> None:
    _publish_two_candidates(world, allow_failover=True)


@given('caller A 的 alias "chat" 有两个候选端点且策略禁止故障转移')
def two_candidates_failover_denied(world: dict[str, Any]) -> None:
    _publish_two_candidates(world, allow_failover=False)


@given("第一个候选在请求发送前失败")
def first_candidate_fails_before_send(
    world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(SECOND_KEY)


@given("第一个候选已收到请求后超时且结果不明")
def first_candidate_times_out_after_send(world: dict[str, Any]) -> None:
    delayed = ScriptedResponse(
        status=200, json_body=chat_response(model="upstream-first"), delay_seconds=5.0
    )
    world["secondary"].respond_with(CHAT_PATH, delayed)


@given('caller A 的 alias "chat" 的唯一候选端点已连续发送失败达到阈值')
def only_endpoint_reached_failure_threshold(world: dict[str, Any]) -> None:
    harness = _harness(world)
    _publish(world, AliasSpec())
    script_chat(harness.upstream, status=500)
    for index in range(2):
        response = _post_chat(world, f"warm-{index}")
        assert response.status_code == HTTPStatus.BAD_GATEWAY, response.text
    script_chat(harness.upstream)
    world["count_before"] = harness.upstream.count(CHAT_PATH)


@given("caller A 在当前窗口内的调用次数已达到配额")
def caller_a_reached_quota(world: dict[str, Any]) -> None:
    harness = _harness(world, config=admission_config(rate_limits=caller_rate_limit(1)))
    _publish(world, AliasSpec())
    script_chat(harness.upstream)
    first = _post_chat(world, "quota-first")
    assert first.status_code == HTTPStatus.OK, first.text
    world["count_before"] = harness.upstream.count(CHAT_PATH)


@given('caller A 的端点使用密钥引用 "env:UPSTREAM_KEY" 与内部 base_url')
def endpoint_uses_secret_ref(world: dict[str, Any]) -> None:
    _publish(world, AliasSpec(secret_ref="env:UPSTREAM_KEY"))


@given('caller A 以管理员身份发布 alias "chat" 的 route revision 1')
def admin_publishes_route(world: dict[str, Any]) -> None:
    _publish(world, AliasSpec())


@given("caller A 发布 route revision 时事务在写入事件后回滚")
def publish_rolls_back_after_event(world: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    harness = _harness(world)
    _publish(world, AliasSpec())
    script_chat(harness.upstream)
    admin = _admin()
    assert (
        register_model(harness.client, admin, model_id="m-rollback").status_code
        == HTTPStatus.CREATED
    )
    endpoint = EndpointSpec("e-rollback", "m-rollback", "upstream-rollback")
    assert register_endpoint(harness.client, admin, endpoint).status_code == HTTPStatus.CREATED
    original = PostgresEventOutbox.append

    async def append_then_fail(self: Any, draft: Any) -> int:
        await original(self, draft)
        raise RuntimeError("simulated failure after event write")

    monkeypatch.setattr(PostgresEventOutbox, "append", append_then_fail)
    route = RouteSpec(alias="rollback", model_id="m-rollback", candidates=(("e-rollback", 1),))
    world["rolled_back"] = publish_route(harness.client, admin, route)


@when("调用在完成阶段事务回滚", target_fixture="response")
def completion_rolls_back(world: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> httpx.Response:
    async def fail(self: Any, invocation: Any) -> None:
        raise RuntimeError("simulated completion failure")

    monkeypatch.setattr(PostgresInvocationRepository, "complete", fail)
    return _post_chat(world, "rollback-2")


@given('caller A 已发布支持 rerank 的 alias "rank" 与固定维度的 alias "embed"')
def rank_and_embed_published(world: dict[str, Any]) -> None:
    rank = AliasSpec(
        alias="rank",
        model_id="m-rank",
        endpoint_id="e-rank",
        provider_model_id="upstream-rank",
        capabilities=RANK_CAPABILITIES,
    )
    embed = AliasSpec(
        alias="embed",
        model_id="m-embed",
        endpoint_id="e-embed",
        provider_model_id="upstream-embed",
        capabilities=EMBED_CAPABILITIES,
    )
    _publish(world, rank)
    _publish(world, embed)
    script_rerank(_harness(world).upstream)


@given('caller A 的 alias "chat" 满足 chat profile 且 alias "embed" 满足 embeddings profile')
def chat_and_embed_profiles(world: dict[str, Any]) -> None:
    _publish(world, AliasSpec())
    embed = AliasSpec(
        alias="embed",
        model_id="m-embed",
        endpoint_id="e-embed",
        provider_model_id="upstream-embed",
        capabilities=EMBED_CAPABILITIES,
    )
    _publish(world, embed)


def _register_m1(world: dict[str, Any], display_name: str, key: str) -> httpx.Response:
    body = {
        "model_id": "m1",
        "display_name": display_name,
        "capabilities": CHAT_CAPABILITIES,
        "max_context_tokens": 4096,
        "max_output_tokens": 512,
    }
    admin = ADMIN
    return _harness(world).client.post(
        f"{admin.base}/models", headers={**admin.headers, "Idempotency-Key": key}, json=body
    )


@when(
    '管理员以同一 Idempotency-Key 与同一请求体两次注册 model_id "m1"',
    target_fixture="response",
)
def admin_registers_twice(world: dict[str, Any]) -> httpx.Response:
    world["first"] = _register_m1(world, "Model m1", "register-m1")
    world["second"] = _register_m1(world, "Model m1", "register-m1")
    return world["second"]


@when('管理员以同一 Idempotency-Key 携带不同请求体注册 model_id "m1"', target_fixture="response")
def admin_registers_conflict(world: dict[str, Any]) -> httpx.Response:
    admin_registers_twice(world)
    return _register_m1(world, "Model m1 renamed", "register-m1")


@when("管理员注册 base_url 为 http 的端点", target_fixture="response")
def admin_registers_http_endpoint(world: dict[str, Any]) -> httpx.Response:
    harness = _harness(world)
    admin = _admin()
    assert (
        register_model(harness.client, admin, model_id="m-http").status_code == HTTPStatus.CREATED
    )
    http_endpoint = EndpointSpec(
        "e-http", "m-http", "upstream-http", "http://upstream.example.test/v1"
    )
    return register_endpoint(harness.client, admin, http_endpoint)


@when("caller A 列出模型", target_fixture="response")
def caller_a_lists(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.get(_path(CALLER_A, "/models"), headers=headers())


@when('caller A 查询 alias "chat" 的能力', target_fixture="response")
def caller_a_queries_capabilities(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.get(
        _path(CALLER_A, "/models/chat/capabilities"), headers=headers()
    )


@when('caller A 以 execution_mode "async" 调用原生 chat completions', target_fixture="response")
def caller_a_calls_async(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        CHAT,
        headers=headers(idempotency_key="async-1"),
        json=chat_body(execution_mode="async"),
    )


@when("caller A 同步调用 chat completions", target_fixture="response")
@when("caller A 同步调用原生 chat completions", target_fixture="response")
def caller_a_calls_chat(world: dict[str, Any]) -> httpx.Response:
    return _post_chat(world, "chat-1")


@when("caller A 再次调用 chat completions", target_fixture="response")
def caller_a_calls_chat_again(world: dict[str, Any]) -> httpx.Response:
    return _post_chat(world, "chat-again")


@when("caller A 同步调用原生 embeddings", target_fixture="response")
def caller_a_calls_embeddings(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        EMBED, headers=headers(idempotency_key="embed-1"), json=embed_body()
    )


@when("caller A 同步调用原生 rerank", target_fixture="response")
def caller_a_calls_rerank(world: dict[str, Any]) -> httpx.Response:
    body = {"alias": "rank", "query": "查询", "documents": ["文档一", "文档二"]}
    return _harness(world).client.post(RERANK, headers=headers(idempotency_key="rank-1"), json=body)


@when("caller A 以未声明的 dimensions 调用原生 embeddings", target_fixture="response")
def caller_a_calls_embeddings_with_dimensions(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        EMBED, headers=headers(idempotency_key="embed-dim"), json=embed_body(dimensions=3)
    )


@when(
    "caller A 以同一 Idempotency-Key 与同一请求体两次调用 chat completions",
    target_fixture="response",
)
def caller_a_replays_same_key(world: dict[str, Any]) -> httpx.Response:
    world["first"] = _post_chat(world, "replay-1")
    return _post_chat(world, "replay-1")


@when('caller A 以 Idempotency-Key "k1" 携带不同请求体再次调用', target_fixture="response")
def caller_a_reuses_key_with_other_body(world: dict[str, Any]) -> httpx.Response:
    harness = _harness(world)
    world["count_before"] = harness.upstream.count(CHAT_PATH)
    return harness.client.post(
        CHAT, headers=headers(idempotency_key="k1"), json=chat_body(max_completion_tokens=16)
    )


@when("caller A 通过 OpenAI 兼容入口提交含有未定义字段的请求体", target_fixture="response")
def caller_a_openai_unknown_field(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        OPENAI_CHAT, headers=bearer_headers(), json={**openai_chat_body(), "tools": []}
    )


@when("caller A 向原生 chat completions 提交含有未定义字段的请求体", target_fixture="response")
def caller_a_native_unknown_field(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        CHAT, headers=headers(idempotency_key="unknown-1"), json={**chat_body(), "tools": []}
    )


@when("caller A 请求 /openai/v1/responses", target_fixture="response")
def caller_a_requests_responses(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        "/openai/v1/responses", headers=bearer_headers(), json=openai_chat_body()
    )


@when("caller A 请求 /openai/v1/rerank", target_fixture="response")
def caller_a_requests_openai_rerank(world: dict[str, Any]) -> httpx.Response:
    body = {"model": "chat", "query": "q", "documents": ["d"]}
    return _harness(world).client.post("/openai/v1/rerank", headers=bearer_headers(), json=body)


@when("caller A 请求原生 /model-responses 与 /model-batches", target_fixture="response")
def caller_a_requests_native_unregistered(world: dict[str, Any]) -> httpx.Response:
    harness = _harness(world)
    auth = headers(idempotency_key="unregistered")
    responses = [
        harness.client.post(f"{ADMIN_BASE}/model-{name}", headers=auth, json=chat_body())
        for name in ("responses", "batches")
    ]
    world["unregistered"] = responses
    return responses[0]


@when("caller A 通过 OpenAI 兼容入口请求 chat completions", target_fixture="response")
def caller_a_openai_chat(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.post(
        OPENAI_CHAT, headers=bearer_headers(), json=openai_chat_body()
    )


@when("caller A 通过 OpenAI 兼容入口请求 embeddings", target_fixture="response")
def caller_a_openai_embeddings(world: dict[str, Any]) -> httpx.Response:
    body = {"model": "embed", "input": "hello"}
    return _harness(world).client.post(OPENAI_EMBED, headers=bearer_headers(), json=body)


@when("caller A 请求 /openai/v1/models", target_fixture="response")
def caller_a_openai_models(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.get("/openai/v1/models", headers=bearer_headers())


@when("caller A 请求 /openai/v1/models?profile=embeddings", target_fixture="response")
def caller_a_openai_models_embeddings(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.get(
        "/openai/v1/models", params={"profile": "embeddings"}, headers=bearer_headers()
    )


@when("caller A 请求 /openai/v1/models?profile=responses", target_fixture="response")
def caller_a_openai_models_responses(world: dict[str, Any]) -> httpx.Response:
    return _harness(world).client.get(
        "/openai/v1/models", params={"profile": "responses"}, headers=bearer_headers()
    )


@when("caller A 调用模型且上游返回错误、无效响应或正常响应", target_fixture="response")
def caller_a_calls_with_leaky_upstream(world: dict[str, Any]) -> httpx.Response:
    harness = _harness(world)
    world["bodies"] = []
    leak_scripts: tuple[dict[str, Any], ...] = (
        {"status": 500},
        {"status": 200, "body": b"{not json"},
        {},
    )
    for index, script in enumerate(leak_scripts):
        script_chat(harness.upstream, **script)
        world["bodies"].append(_post_chat(world, f"leak-{index}").text)
    admin = _admin()
    assert (
        register_model(harness.client, admin, model_id="m-leak").status_code == HTTPStatus.CREATED
    )
    endpoint = EndpointSpec("e-leak", "m-leak", "upstream-chat", BASE_URL, "env:UPSTREAM_KEY")
    world["endpoint_view"] = register_endpoint(harness.client, admin, endpoint).text
    return harness.client.get(_path(CALLER_A, "/models/chat/capabilities"), headers=headers())


@then('只返回 caller A 自己的 alias "chat" 及其 route revision')
def only_caller_a_alias(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK
    data = response.json()["data"]
    assert [(item["alias"], item["model_id"], item["route_revision"]) for item in data] == [
        ("chat", MODEL_CHAT_A, 1)
    ]


@then("caller B 列出模型时看不到 caller A 的任何 alias")
def caller_b_sees_no_caller_a_alias(world: dict[str, Any]) -> None:
    listed = _harness(world).client.get(
        _path(CALLER_B, "/models"), headers=headers(caller_id=CALLER_B)
    )
    assert [item["model_id"] for item in listed.json()["data"]] == [MODEL_CHAT_B]


@then("caller A 查询 caller B 专属的 alias 能力得到 404 alias_not_found")
def caller_a_cannot_see_caller_b_alias(world: dict[str, Any]) -> None:
    hidden_alias = AliasSpec(
        alias="b-only", model_id="m-b-only", endpoint_id="e-b-only", provider_model_id="upstream-b"
    )
    _publish(world, hidden_alias, caller_id=CALLER_B)
    hidden = _harness(world).client.get(
        _path(CALLER_A, "/models/b-only/capabilities"), headers=headers()
    )
    assert hidden.status_code == HTTPStatus.NOT_FOUND
    assert hidden.json()["code"] == "alias_not_found"


@then("响应包含 model_id、route_revision 1 与模型能力")
def capabilities_contains_model(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK
    body = response.json()
    assert body["model_id"] == "m-chat"
    assert body["route_revision"] == 1
    assert body["capabilities"] == CHAT_CAPABILITIES


@then('execution_modes 为 ["sync"] 且 stream、responses、batches 均为 false')
def execution_modes_sync(world: dict[str, Any], response: httpx.Response) -> None:
    body = response.json()
    assert body["execution_modes"] == ["sync"]
    assert body["stream"] is False
    assert body["responses"] is False
    assert body["batches"] is False


@then("profiles 只列出该路由满足的 OpenAI profile")
def profiles_list_satisfied(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.json()["profiles"] == ["chat_completions"]


@then("响应为 422 且错误码为 execution_mode_unsupported")
def async_rejected(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["code"] == "execution_mode_unsupported"


@then("上游收到的请求数为 0")
def upstream_count_zero(world: dict[str, Any], response: httpx.Response) -> None:
    harness = _harness(world)
    assert harness.upstream.count(CHAT_PATH) + harness.upstream.count("/v1/embeddings") == 0


@then("响应 200 且 model 为上游实际模型标识、route_revision 为 1")
def chat_actual_route(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK, response.text
    body = response.json()
    assert body["model"] == "upstream-chat"
    assert body["route_revision"] == 1


@then("usage 为已知的 prompt_tokens、completion_tokens、total_tokens")
def chat_usage_known(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.json()["usage"] == {
        "status": "known",
        "prompt_tokens": 3,
        "completion_tokens": 5,
        "total_tokens": 8,
    }


@then("finish_reason 为 stop 且包含 invocation_id 与 provider_request_id")
def chat_finish_and_ids(world: dict[str, Any], response: httpx.Response) -> None:
    body = response.json()
    assert body["finish_reason"] == "stop"
    assert body["invocation_id"]
    assert body["provider_request_id"] == "req-chat-1"


@then("响应 200 且正文省略整个 usage 字段")
def openai_chat_omits_usage(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK, response.text
    assert "usage" not in response.json()
    assert response.json()["choices"][0]["message"]["content"] == "pong"


@then("正文不包含任何为 0 伪造的用量字段")
@then("正文不包含为 0 伪造的 token 计数")
def no_fake_zero_usage(world: dict[str, Any], response: httpx.Response) -> None:
    assert "_tokens" not in response.text


@then("响应 502 且错误码为 usage_unavailable")
def openai_embeddings_usage_unavailable(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.BAD_GATEWAY
    assert response.json()["error"]["code"] == "usage_unavailable"


@then("响应头 x-should-retry 为 false")
def should_retry_false(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.headers.get("x-should-retry") == "false"


@then('响应 200 且 usage 的 status 为 "unknown"')
def native_usage_unknown(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK, response.text
    assert response.json()["usage"] == {"status": "unknown"}


@then("第二次响应与第一次响应的状态码、响应头和响应字节完全一致")
def replay_identical(world: dict[str, Any], response: httpx.Response) -> None:
    first: httpx.Response = world["first"]
    assert response.status_code == first.status_code == HTTPStatus.OK
    assert response.content == first.content
    assert dict(response.headers) == dict(first.headers)


@then("上游只收到一次请求")
def upstream_received_once(world: dict[str, Any], response: httpx.Response) -> None:
    assert _harness(world).upstream.count(CHAT_PATH) == 1


@then("响应 409 且错误码为 idempotency_key_conflict")
def conflict_409(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.CONFLICT, response.text
    assert response.json()["code"] == "idempotency_key_conflict"


@then("上游请求数保持不变")
def upstream_count_unchanged(world: dict[str, Any], response: httpx.Response) -> None:
    assert _harness(world).upstream.count(CHAT_PATH) == world["count_before"]


@then("响应 400 且错误码为 unsupported_parameter 并指出字段名")
def openai_unsupported_parameter(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.BAD_REQUEST
    error = response.json()["error"]
    assert error["code"] == "unsupported_parameter"
    assert error["param"] == "tools"


@then("响应为 422 的 problem+json 且错误码为 invalid_request")
def native_invalid_request(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["code"] == "invalid_request"


@then("响应 404 且错误码为 unsupported_endpoint")
def responses_404(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert response.json()["error"]["code"] == "unsupported_endpoint"


@then("响应 404")
def response_404(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.NOT_FOUND


@then("两个请求均为 404 且没有创建任何调用记录")
def unregistered_404_without_invocations(world: dict[str, Any], response: httpx.Response) -> None:
    assert [item.status_code for item in world["unregistered"]] == [
        HTTPStatus.NOT_FOUND,
        HTTPStatus.NOT_FOUND,
    ]
    assert count_rows(world["postgres"], "model_invocations") == 0


@then("响应 200 且实际模型为第二个候选的上游模型")
def failover_to_second(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK, response.text
    assert response.json()["model"] == "upstream-second"


@then("第一个候选的上游请求数为 0 而第二个候选的上游请求数为 1")
def first_zero_second_one(world: dict[str, Any], response: httpx.Response) -> None:
    assert world["secondary"].count(CHAT_PATH) == 0
    assert _harness(world).upstream.count(CHAT_PATH) == 1


@then("响应 503 且错误码为 outcome_unknown")
def outcome_unknown(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE, response.text
    assert response.json()["code"] == "outcome_unknown"


@then("第二个候选的上游请求数为 0")
def second_zero(world: dict[str, Any], response: httpx.Response) -> None:
    assert _harness(world).upstream.count(CHAT_PATH) == 0


@then("响应为错误且第二个候选的上游请求数为 0")
def error_without_failover(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code >= HTTPStatus.BAD_REQUEST
    second_zero(world, response)


@then("响应 503 且错误码为 circuit_open 并包含 retry_after_ms")
def circuit_open(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE, response.text
    body = response.json()
    assert body["code"] == "circuit_open"
    assert body["retry_after_ms"] >= 1
    assert response.headers["retry-after"].isdigit()


@then("上游请求数不再增加")
def upstream_count_frozen(world: dict[str, Any], response: httpx.Response) -> None:
    assert _harness(world).upstream.count(CHAT_PATH) == world["count_before"]


@then("响应 429 且错误码为 rate_limit_exceeded")
def rate_limited(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS, response.text
    assert response.json()["code"] == "rate_limit_exceeded"


@then("响应包含 Retry-After")
def retry_after_present(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.headers["retry-after"].isdigit()


@then("响应正文、错误正文、服务日志与 outbox 事件都不包含密钥值与 base_url")
def nothing_leaked(
    world: dict[str, Any], response: httpx.Response, caplog: pytest.LogCaptureFixture
) -> None:
    events = json.dumps(read_events(world["postgres"]), ensure_ascii=False)
    for text_value in (
        *world["bodies"],
        world["endpoint_view"],
        response.text,
        caplog.text,
        events,
    ):
        assert UPSTREAM_SECRET not in text_value
        assert "upstream.example.test" not in text_value


@then("注册端点的响应不包含 secret_ref 与 base_url")
def endpoint_view_is_sanitized(world: dict[str, Any], response: httpx.Response) -> None:
    view = json.loads(world["endpoint_view"])
    assert set(view) == {
        "endpoint_id",
        "model_id",
        "provider_id",
        "provider_model_id",
        "data_region",
    }


@then("事务提交后 outbox 含有 model.route_revision_published 事件")
def outbox_has_published_event(world: dict[str, Any]) -> None:
    published = _events_of(world, "model.route_revision_published")
    assert [item["payload"]["alias"] for item in published] == ["chat"]
    assert published[0]["payload"]["revision"] == 1


@then("事件 payload 只含 alias、revision 与候选数量")
def published_payload_minimal(world: dict[str, Any]) -> None:
    published = _events_of(world, "model.route_revision_published")
    assert set(published[0]["payload"]) == {"alias", "revision", "candidate_count"}


@when("caller A 的调用成功或失败", target_fixture="response")
def caller_a_invocation_succeeds_or_fails(world: dict[str, Any]) -> httpx.Response:
    harness = _harness(world)
    script_chat(harness.upstream)
    assert _post_chat(world, "event-ok").status_code == HTTPStatus.OK
    script_chat(harness.upstream, status=500)
    return _post_chat(world, "event-fail")


@then("outbox 分别含有 model.invocation_completed 或 model.invocation_failed 事件")
def outbox_has_invocation_events(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.BAD_GATEWAY
    types = {item["event_type"] for item in read_events(world["postgres"])}
    assert {
        "model.invocation_started",
        "model.invocation_completed",
        "model.invocation_failed",
    } <= types


@then("事件不含请求或响应正文")
def events_carry_no_bodies(world: dict[str, Any]) -> None:
    for item in read_events(world["postgres"]):
        assert not FORBIDDEN_KEYS & _keys(item["payload"])


@then("数据库中不存在该 route revision、alias 更新或事件")
def rollback_left_nothing(world: dict[str, Any]) -> None:
    rolled_back: httpx.Response = world["rolled_back"]
    assert rolled_back.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert rolled_back.json()["code"] == "model_unavailable"
    assert count_rows(world["postgres"], "route_revisions") == 1
    assert count_rows(world["postgres"], "model_events") == 1
    assert read_events(world["postgres"])[0]["aggregate_id"] == "alias:chat"


@then("调用返回 model_unavailable 且不残留完成态幂等记录或事件")
def completion_rollback_leaves_no_completed_state(
    world: dict[str, Any], response: httpx.Response
) -> None:
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE, response.text
    assert response.json()["code"] == "model_unavailable"
    assert _completed_idempotency_rows(world["postgres"]) == 0
    assert not _events_of(world, "model.invocation_completed")
    assert not _events_of(world, "model.invocation_failed")


@then("第二次响应与第一次一致且模型只有一条记录")
def register_replayed(world: dict[str, Any], response: httpx.Response) -> None:
    first: httpx.Response = world["first"]
    second: httpx.Response = world["second"]
    assert first.status_code == second.status_code == HTTPStatus.CREATED
    assert first.content == second.content
    assert count_rows(world["postgres"], "models") == 1


@then("响应 400 且错误码为 invalid_request")
def invalid_request_400(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.BAD_REQUEST, response.text
    assert response.json()["code"] == "invalid_request"


@then("响应 200 且 results 按 relevance_score 降序包含 index")
def rerank_sorted(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK, response.text
    results = response.json()["results"]
    assert results == [{"index": 1, "relevance_score": 0.9}, {"index": 0, "relevance_score": 0.1}]


@then("响应 400 且错误码为 unsupported_dimensions")
def unsupported_dimensions(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.BAD_REQUEST, response.text
    assert response.json()["code"] == "unsupported_dimensions"


@then('返回同时包含 "chat" 与 "embed" 的并集列表')
def union_list(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.OK, response.text
    data = response.json()["data"]
    assert sorted(item["id"] for item in data) == ["chat", "embed"]
    assert all(item["object"] == "model" and item["owned_by"] == "ars" for item in data)


@then('只返回 "embed"')
def only_embed(world: dict[str, Any], response: httpx.Response) -> None:
    assert [item["id"] for item in response.json()["data"]] == ["embed"]


@then("响应 400 且错误码为 unsupported_profile")
def unsupported_profile(world: dict[str, Any], response: httpx.Response) -> None:
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "unsupported_profile"


def _events_of(world: dict[str, Any], event_type: str) -> list[dict[str, Any]]:
    return [item for item in read_events(world["postgres"]) if item["event_type"] == event_type]


def _completed_idempotency_rows(postgres: ModelPostgres) -> int:
    async def query() -> int:
        async with postgres.admin_engine.connect() as connection:
            value = await connection.scalar(
                text(
                    "SELECT count(*) FROM model.model_idempotency "
                    "WHERE state = 'completed' AND operation = 'model.chat_completions'"
                )
            )
        return int(value or 0)

    return asyncio.run(query())


def _keys(value: Any) -> set[str]:
    if isinstance(value, dict):
        return set(value) | set().union(*(_keys(item) for item in value.values()))
    if isinstance(value, list):
        return set().union(*(_keys(item) for item in value)) if value else set()
    return set()
