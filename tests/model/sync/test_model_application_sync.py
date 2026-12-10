"""InvocationService：同步调用、路由过滤、故障转移、熔断、限流与错误归类，双后端共用检查。"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from http import HTTPStatus

import pytest
from model.sync.runtime import ModelPostgres
from model.sync.test_model_application_registry import FailingEventsUnitOfWork
from model.sync.test_model_application_units import (
    CHAT_RESULT,
    KNOWN,
    NOW,
    Rig,
    caller_rate_limit,
    chat_command,
    embedding_command,
    harness,
    memory_rig,
    postgres_rig,
    principal,
    provider_error,
    rerank_command,
)

from ars.domains.model.application import ExecutionMode
from ars.domains.model.application.idempotency import request_hash
from ars.domains.model.domain.errors import (
    ExecutionModeUnsupported,
    IdempotencyConflict,
    IdempotencyKeyRequired,
    ModelUnavailable,
)
from ars.domains.model.domain.events import (
    INVOCATION_COMPLETED,
    INVOCATION_FAILED,
    INVOCATION_STARTED,
)
from ars.domains.model.providers.spi import (
    ChatRequest,
    ChatResult,
    EmbeddingRequest,
    EmbeddingResult,
    EndpointBinding,
    ProviderContext,
    ProviderErrorCode,
    RerankRequest,
    RerankResult,
    Usage,
)

pytestmark = pytest.mark.asyncio
CHAT = "model.chat_completions"
OPENAI_CHAT = "openai:chat_completions"
OPENAI_EMBEDDINGS = "openai:embeddings"
COOLDOWN_SECONDS = 10
RATE_WINDOW_SECONDS = 60
ONE_SECOND_MS = 1000
STARTED_SEQ = 1
TERMINAL_SEQ = 2
FORBIDDEN_PAYLOAD = ("messages", "content", "input", "query", "documents", "embedding", "secret")


async def invocation_events_of(rig: Rig) -> list[tuple[str, str, int, dict[str, object]]]:
    return [item for item in await rig.events() if item[1].startswith("invocation:")]


async def check_chat_success_records_route_and_usage(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    result = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="k1", renderer=rig.renderer
    )
    body = json.loads(result.body)
    assert result.status_code == HTTPStatus.OK and result.replayed is False
    assert body["model"] == "upstream-chat" and body["route_revision"] == 1
    assert body["provider_request_id"] == "req-1" and body["finish_reason"] == "stop"
    assert body["usage"] == KNOWN.total_tokens and body["usage_known"] is True
    assert rig.provider.calls == ["e1"]
    assert rig.provider.contexts[0].tenant_id == "tenant-1"
    assert rig.provider.contexts[0].caller_id == "caller-a"
    assert rig.provider.contexts[0].request_id == body["invocation_id"]
    rows = await rig.invocation_rows()
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "succeeded" and row["route_revision"] == 1
    assert row["endpoint_id"] == "e1" and row["provider_model_id"] == "upstream-chat"
    assert row["provider_request_id"] == "req-1" and row["finish_reason"] == "stop"
    assert (row["prompt_tokens"], row["completion_tokens"], row["total_tokens"]) == (3, 5, 8)
    assert row["error_code"] is None and isinstance(row["latency_ms"], int)
    invocation_events = await invocation_events_of(rig)
    kinds = [(item[0], item[2]) for item in invocation_events]
    assert kinds == [
        (INVOCATION_STARTED, STARTED_SEQ),
        (INVOCATION_COMPLETED, TERMINAL_SEQ),
    ]
    completed = invocation_events[1][3]
    assert completed["usage_known"] is True and completed["status"] == "succeeded"
    records = [item for item in await rig.idempotency() if item[0] == CHAT]
    assert [(item[0], item[1], item[2], item[3]) for item in records] == [
        (CHAT, "k1", "completed", HTTPStatus.OK)
    ]
    assert records[0][4] == result.body


async def check_embeddings_and_rerank_succeed(rig: Rig) -> None:
    await rig.publish("embed", "e1", chat=False, embedding=True)
    await rig.publish("rank", "e2", model_id="m2", chat=False, rerank=True)
    caller = principal()
    embedded = await rig.invocations.embeddings(
        caller, command=embedding_command(), idempotency_key="e", renderer=rig.renderer
    )
    assert json.loads(embedded.body)["vectors"] == [[0.1, 0.2], [0.3, 0.4]]
    assert json.loads(embedded.body)["encoding_format"] == "float"
    ranked = await rig.invocations.rerank(
        caller, command=rerank_command(), idempotency_key="r", renderer=rig.renderer
    )
    assert json.loads(ranked.body)["results"] == [[1, 0.9], [0, 0.1]]
    rows = await rig.invocation_rows()
    assert [row["operation"] for row in rows] == ["model.embeddings", "model.rerank"]
    assert all(row["status"] == "succeeded" and row["finish_reason"] is None for row in rows)


async def check_failover_only_when_not_sent(rig: Rig) -> None:
    await rig.publish("chat", "e1", "e2")
    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.TIMEOUT, sent=False)
    caller = principal()
    switched = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="not-sent", renderer=rig.renderer
    )
    assert switched.status_code == HTTPStatus.OK
    assert rig.provider.calls == ["e1", "e2"]
    assert (await rig.invocation_rows())[0]["endpoint_id"] == "e2"

    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.TIMEOUT, sent=True, unknown=True)
    stuck = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="sent", renderer=rig.renderer
    )
    assert (
        stuck.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        and json.loads(stuck.body)["code"] == "outcome_unknown"
    )
    assert rig.provider.calls == ["e1", "e2", "e1"]
    rows = await rig.invocation_rows()
    assert rows[1]["status"] == "outcome_unknown" and rows[1]["error_code"] == "outcome_unknown"
    assert rows[1]["endpoint_id"] == "e1"
    assert sorted((item[0], item[2]) for item in await invocation_events_of(rig)) == [
        (INVOCATION_COMPLETED, TERMINAL_SEQ),
        (INVOCATION_FAILED, TERMINAL_SEQ),
        (INVOCATION_STARTED, STARTED_SEQ),
        (INVOCATION_STARTED, STARTED_SEQ),
    ]


async def check_alias_and_capability_failures_are_recorded(rig: Rig) -> None:
    await rig.publish("embed", "e1", chat=False, embedding=True)
    caller = principal()
    missing = await rig.invocations.chat(
        caller, command=chat_command("missing"), idempotency_key="missing", renderer=rig.renderer
    )
    assert (
        missing.status_code == HTTPStatus.NOT_FOUND
        and json.loads(missing.body)["code"] == "alias_not_found"
    )
    unsupported = await rig.invocations.chat(
        caller, command=chat_command("embed"), idempotency_key="unsupported", renderer=rig.renderer
    )
    assert unsupported.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert json.loads(unsupported.body)["code"] == "capability_unsupported"
    assert rig.provider.calls == []
    rows = await rig.invocation_rows()
    assert [row["status"] for row in rows] == ["failed", "failed"]
    assert [row["error_code"] for row in rows] == ["alias_not_found", "capability_unsupported"]
    assert all(row["route_revision"] is None for row in rows)
    failed = sorted(
        (item for item in await invocation_events_of(rig) if item[0] == INVOCATION_FAILED),
        key=lambda item: str(item[3]["error_code"]),
    )
    assert [item[3]["error_code"] for item in failed] == [
        "alias_not_found",
        "capability_unsupported",
    ]
    assert all(item[2] == TERMINAL_SEQ for item in failed)


async def check_async_writes_nothing(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    for build in (chat_command, embedding_command, rerank_command):
        with pytest.raises(ExecutionModeUnsupported):
            build(execution_mode=ExecutionMode.ASYNC)
    with pytest.raises(ExecutionModeUnsupported):
        await rig.invocations.chat(
            caller,
            command=chat_command(execution_mode=ExecutionMode.ASYNC),
            idempotency_key="async",
            renderer=rig.renderer,
        )
    assert await rig.count("model_invocations") == 0
    assert all(
        item[0].startswith("model.register") or item[0] == "model.publish_route"
        for item in await rig.idempotency()
    )
    assert all(item[0] == "model.route_revision_published" for item in await rig.events())
    assert rig.provider.calls == []


async def check_openai_without_key_is_independent(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    for _ in range(2):
        result = await rig.invocations.chat(
            caller,
            command=chat_command(),
            idempotency_key=None,
            renderer=rig.renderer,
            request_mapping={"model": "chat", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert result.status_code == HTTPStatus.OK
    assert rig.provider.calls == ["e1", "e1"]
    assert [row["operation"] for row in await rig.invocation_rows()] == [OPENAI_CHAT, OPENAI_CHAT]
    assert [item for item in await rig.idempotency() if item[0] == OPENAI_CHAT] == []
    assert len(await invocation_events_of(rig)) == 2 * 2


async def check_openai_hash_distinguishes_omitted_and_null(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    first = await rig.invocations.chat(
        caller,
        command=chat_command(),
        idempotency_key="same",
        renderer=rig.renderer,
        request_mapping={"model": "chat", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert first.status_code == HTTPStatus.OK
    with pytest.raises(IdempotencyConflict):
        await rig.invocations.chat(
            caller,
            command=chat_command(temperature=None),
            idempotency_key="same",
            renderer=rig.renderer,
            request_mapping={
                "model": "chat",
                "messages": [{"role": "user", "content": "hi"}],
                "temperature": None,
            },
        )
    assert rig.provider.calls == ["e1"]
    row = (await rig.invocation_rows())[0]
    assert row["operation"] == OPENAI_CHAT


async def check_embeddings_unknown_usage_follows_renderer(rig: Rig) -> None:
    await rig.publish("embed", "e1", chat=False, embedding=True)
    rig.provider.scripts["e1"] = EmbeddingResult(
        vectors=((1.0, 2.0),),
        usage=Usage.unknown(),
        provider_request_id="req-u",
        provider_model="upstream-embed",
    )
    caller = principal()
    native = await rig.invocations.embeddings(
        caller, command=embedding_command(), idempotency_key="native", renderer=rig.renderer
    )
    assert native.status_code == HTTPStatus.OK and json.loads(native.body)["usage_known"] is False
    rig.renderer.reject_unknown_usage = True
    rejected = await rig.invocations.embeddings(
        caller,
        command=embedding_command(),
        idempotency_key="openai",
        renderer=rig.renderer,
        request_mapping={"model": "embed", "input": "hello"},
    )
    assert rejected.status_code == HTTPStatus.BAD_GATEWAY
    assert json.loads(rejected.body)["code"] == "usage_unavailable"
    rows = await rig.invocation_rows()
    assert [row["status"] for row in rows] == ["succeeded", "succeeded"]
    assert all(row["total_tokens"] is None for row in rows)
    records = [item for item in await rig.idempotency() if item[1] in ("native", "openai")]
    assert [(item[0], item[1], item[3]) for item in records] == [
        ("model.embeddings", "native", HTTPStatus.OK),
        (OPENAI_EMBEDDINGS, "openai", HTTPStatus.BAD_GATEWAY),
    ]


CHECKS: tuple[Callable[[Rig], Awaitable[None]], ...] = (
    check_chat_success_records_route_and_usage,
    check_embeddings_and_rerank_succeed,
    check_failover_only_when_not_sent,
    check_alias_and_capability_failures_are_recorded,
    check_async_writes_nothing,
    check_openai_without_key_is_independent,
    check_openai_hash_distinguishes_omitted_and_null,
    check_embeddings_unknown_usage_follows_renderer,
)


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_in_memory_sync(check: Callable[[Rig], Awaitable[None]]) -> None:
    await check(await memory_rig())


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_postgres_sync(
    check: Callable[[Rig], Awaitable[None]],
    clean_model: None,
    model_postgres: ModelPostgres,
) -> None:
    await check(postgres_rig(model_postgres))


# ---- 仅内存后端：需要推进时钟或注入故障的场景 ----


async def test_native_requires_idempotency_key_before_writing() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    with pytest.raises(IdempotencyKeyRequired):
        await rig.invocations.chat(
            principal(), command=chat_command(), idempotency_key=None, renderer=rig.renderer
        )
    assert rig.provider.calls == []
    assert all(item[0] == "model.route_revision_published" for item in rig.events())
    models = await rig.services.invocations.list_openai_models(principal(), profile=None)
    assert models["data"] == [
        {
            "id": "chat",
            "object": "model",
            "created": int(NOW.timestamp()),
            "owned_by": "ars",
        }
    ]


async def test_request_limits_are_rejected_before_upstream() -> None:
    rig = harness()
    await rig.publish("chat", "e1", max_output_tokens=16)
    await rig.publish("embed", "e2", model_id="m2", chat=False, embedding=True)
    too_many = await rig.invocations.chat(
        principal(),
        command=chat_command(max_completion_tokens=17),
        idempotency_key="tokens",
        renderer=rig.renderer,
    )
    assert (
        too_many.status_code == HTTPStatus.BAD_REQUEST
        and json.loads(too_many.body)["code"] == "invalid_request"
    )
    dimensions = await rig.invocations.embeddings(
        principal(),
        command=embedding_command(dimensions=3),
        idempotency_key="dims",
        renderer=rig.renderer,
    )
    assert dimensions.status_code == HTTPStatus.BAD_REQUEST
    assert json.loads(dimensions.body)["code"] == "unsupported_dimensions"
    assert rig.provider.calls == []
    assert [row.error_code for row in rig.invocations_of(CHAT)] == ["invalid_request"]
    assert [row.error_code for row in rig.invocations_of("model.embeddings")] == [
        "unsupported_dimensions"
    ]


async def test_policy_and_error_classes_map_to_stable_codes() -> None:
    rig = harness(failure_threshold=10)
    await rig.publish("strict", "e1", allow_failover=False)
    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.TRANSPORT_FAILURE, sent=False)
    kept = await rig.invocations.chat(
        principal(), command=chat_command("strict"), idempotency_key="a", renderer=rig.renderer
    )
    assert kept.status_code == HTTPStatus.BAD_GATEWAY
    assert json.loads(kept.body) == {"code": "upstream_failed", "retryable": True}
    assert rig.provider.calls == ["e1"]

    scripts: list[tuple[ProviderErrorCode, bool, HTTPStatus, str]] = [
        (ProviderErrorCode.POLICY_DENIED, False, HTTPStatus.SERVICE_UNAVAILABLE, "invalid_config"),
        (ProviderErrorCode.UPSTREAM_STATUS, True, HTTPStatus.BAD_GATEWAY, "upstream_failed"),
        (
            ProviderErrorCode.INVALID_RESPONSE,
            True,
            HTTPStatus.BAD_GATEWAY,
            "invalid_upstream_response",
        ),
        (
            ProviderErrorCode.SECRET_REFLECTION,
            True,
            HTTPStatus.BAD_GATEWAY,
            "invalid_upstream_response",
        ),
    ]
    for index, (code, sent, status, expected) in enumerate(scripts):
        rig.provider.scripts["e1"] = provider_error(code, sent=sent)
        failed = await rig.invocations.chat(
            principal(),
            command=chat_command("strict"),
            idempotency_key=f"err-{index}",
            renderer=rig.renderer,
        )
        assert (failed.status_code, json.loads(failed.body)["code"]) == (status, expected)
    rows = rig.invocations_of(CHAT)
    assert [row.error_code for row in rows] == [
        "upstream_failed",
        "invalid_config",
        "upstream_failed",
        "invalid_upstream_response",
        "invalid_upstream_response",
    ]
    assert all(row.status.value == "failed" for row in rows)


async def test_circuit_opens_per_endpoint_and_skips_candidates() -> None:
    rig = harness(failure_threshold=2, cooldown_seconds=COOLDOWN_SECONDS)
    await rig.publish("chat", "e1")
    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.UPSTREAM_STATUS, sent=True)
    for index in range(2):
        await rig.invocations.chat(
            principal(),
            command=chat_command(),
            idempotency_key=f"warm-{index}",
            renderer=rig.renderer,
        )
    assert rig.provider.calls == ["e1", "e1"]
    opened = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="open", renderer=rig.renderer
    )
    assert opened.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert json.loads(opened.body)["code"] == "circuit_open"
    assert json.loads(opened.body)["retry_after_ms"] > 0
    assert opened.headers["retry-after"] == str(COOLDOWN_SECONDS)
    assert rig.provider.calls == ["e1", "e1"]
    assert rig.invocations_of(CHAT)[-1].error_code == "circuit_open"

    rig.clock.advance(COOLDOWN_SECONDS + 1)
    rig.provider.scripts["e1"] = CHAT_RESULT
    recovered = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="probe", renderer=rig.renderer
    )
    assert recovered.status_code == HTTPStatus.OK and rig.provider.calls[-1] == "e1"


async def test_open_candidate_is_skipped_regardless_of_failover_policy() -> None:
    rig = harness(failure_threshold=1, cooldown_seconds=COOLDOWN_SECONDS)
    await rig.publish("chat", "e1", "e2", allow_failover=False)
    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.UPSTREAM_STATUS, sent=True)
    warmed = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="warm", renderer=rig.renderer
    )
    assert warmed.status_code == HTTPStatus.BAD_GATEWAY
    skipped = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="skip", renderer=rig.renderer
    )
    assert skipped.status_code == HTTPStatus.OK
    assert rig.provider.calls == ["e1", "e2"]
    assert rig.invocations_of(CHAT)[-1].endpoint_id == "e2"


async def test_rate_limit_returns_retry_after_without_upstream_call() -> None:
    rig = harness(rate_limits=caller_rate_limit(1))
    await rig.publish("chat", "e1")
    first = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="first", renderer=rig.renderer
    )
    limited = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="second", renderer=rig.renderer
    )
    assert first.status_code == HTTPStatus.OK
    assert (
        limited.status_code == HTTPStatus.TOO_MANY_REQUESTS
        and json.loads(limited.body)["code"] == "rate_limit_exceeded"
    )
    assert int(limited.headers["retry-after"]) >= 1
    assert json.loads(limited.body)["retry_after_ms"] >= ONE_SECOND_MS
    assert rig.provider.calls == ["e1"]
    assert rig.invocations_of(CHAT)[-1].error_code == "rate_limit_exceeded"


class BrokenProvider:
    provider_id = "broken"
    protocol_version = "1"

    async def invoke_chat(
        self, *, binding: EndpointBinding, request: ChatRequest, context: ProviderContext
    ) -> ChatResult:
        raise RuntimeError("boom")

    async def embed(
        self, *, binding: EndpointBinding, request: EmbeddingRequest, context: ProviderContext
    ) -> EmbeddingResult:
        raise RuntimeError("boom")

    async def rerank(
        self, *, binding: EndpointBinding, request: RerankRequest, context: ProviderContext
    ) -> RerankResult:
        raise RuntimeError("boom")


async def test_unexpected_provider_exception_becomes_model_unavailable() -> None:
    rig = harness()
    rig.services.invocations.provider = BrokenProvider()
    await rig.publish("chat", "e1")
    broken = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="broken", renderer=rig.renderer
    )
    assert (
        broken.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        and json.loads(broken.body)["code"] == "model_unavailable"
    )
    assert rig.invocations_of(CHAT)[-1].error_code == "model_unavailable"


async def test_completion_phase_failure_raises_without_residue() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    failing = rig.services.__class__(
        uow=FailingEventsUnitOfWork(rig.uow, fail_on_call=3),
        clock=rig.clock,
        provider=rig.provider,
        admission=rig.services.invocations.admission,
        circuit=rig.services.invocations.circuit,
    )
    with pytest.raises(ModelUnavailable):
        await failing.invocations.chat(
            principal(), command=chat_command(), idempotency_key="tx2", renderer=rig.renderer
        )
    assert rig.provider.calls == ["e1"]
    assert rig.invocations_of(CHAT)[-1].status.value == "prepared"
    invocation_events = [item for item in rig.events() if item[1].startswith("invocation:")]
    assert [item[0] for item in invocation_events] == [INVOCATION_STARTED]
    assert [item[2] for item in invocation_events] == [STARTED_SEQ]
    records = [item for item in rig.idempotency_records() if item.operation == CHAT]
    assert [item.state.value for item in records] == ["in_progress"]


def test_request_hash_uses_profile_operation_and_request() -> None:
    assert request_hash(OPENAI_CHAT, {"a": 1}) == request_hash(OPENAI_CHAT, {"a": 1})
    assert request_hash(OPENAI_CHAT, {"a": 1}) != request_hash(OPENAI_EMBEDDINGS, {"a": 1})


async def test_open_phase_failure_leaves_nothing() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    failing = rig.services.__class__(
        uow=FailingEventsUnitOfWork(rig.uow, fail_on_call=1),
        clock=rig.clock,
        provider=rig.provider,
        admission=rig.services.invocations.admission,
        circuit=rig.services.invocations.circuit,
    )
    with pytest.raises(ModelUnavailable):
        await failing.invocations.chat(
            principal(), command=chat_command(), idempotency_key="tx1", renderer=rig.renderer
        )
    assert rig.provider.calls == []
    assert rig.invocations_of(CHAT) == []
    assert all(item[1].startswith("alias:") for item in rig.events())
    assert all(item.operation != CHAT for item in rig.idempotency_records())


async def test_half_open_probe_is_released_when_admission_rejects() -> None:
    rig = harness(
        failure_threshold=1, cooldown_seconds=COOLDOWN_SECONDS, rate_limits=caller_rate_limit(1)
    )
    await rig.publish("chat", "e1")
    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.UPSTREAM_STATUS, sent=True)
    opened = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="open", renderer=rig.renderer
    )
    assert opened.status_code == HTTPStatus.BAD_GATEWAY
    rig.clock.advance(COOLDOWN_SECONDS + 1)
    limited = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="probe", renderer=rig.renderer
    )
    assert limited.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert json.loads(limited.body)["code"] == "rate_limit_exceeded"
    rig.provider.scripts["e1"] = CHAT_RESULT
    rig.clock.advance(RATE_WINDOW_SECONDS)
    recovered = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="after", renderer=rig.renderer
    )
    assert recovered.status_code == HTTPStatus.OK
    assert rig.provider.calls == ["e1", "e1"]


async def test_half_open_probe_is_released_when_provider_raises_unexpectedly() -> None:
    rig = harness(failure_threshold=1, cooldown_seconds=COOLDOWN_SECONDS)
    await rig.publish("chat", "e1")
    rig.provider.scripts["e1"] = provider_error(ProviderErrorCode.UPSTREAM_STATUS, sent=True)
    await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="open", renderer=rig.renderer
    )
    rig.clock.advance(COOLDOWN_SECONDS + 1)
    rig.provider.scripts["e1"] = RuntimeError("probe crashed before sending")
    crashed = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="probe", renderer=rig.renderer
    )
    assert crashed.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert json.loads(crashed.body)["code"] == "model_unavailable"
    rig.provider.scripts["e1"] = CHAT_RESULT
    recovered = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="after", renderer=rig.renderer
    )
    assert recovered.status_code == HTTPStatus.OK
    # 假 provider 在崩溃前即记录尝试：打开、崩溃的探测、恢复各一次。
    assert rig.provider.calls == ["e1", "e1", "e1"]
