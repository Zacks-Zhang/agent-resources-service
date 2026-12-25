from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressErrorCode,
    EgressLimits,
    EgressPolicy,
    EndpointDefinition,
    HttpMethod,
    IsolatedHttpPool,
    PoolKey,
    PoolLimits,
    SecretMaterial,
)
from ars.plugin_runtime.l1.executor import (
    EgressRuntime,
    ExecutorError,
    ExecutorErrorCode,
    ExecutorServices,
    L1Executor,
    NullAuditSink,
    RevisionBuilder,
    RevisionValidator,
    ToolInvocationContext,
)
from ars.plugin_runtime.l1.executor import runtime as executor_runtime
from ars.plugin_runtime.l1.executor import support as executor_support
from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError, RendererLimits
from ars.plugin_runtime.l1.revisions import (
    HeadDescriptor,
    InMemoryAtomicHeadRegistry,
    RevisionEnvelope,
    RevisionPublisher,
    RevisionRouter,
    TrustEvidence,
)
from ars.plugin_runtime.trust import DecisionCode, TrustDecision

PLUGIN = Path("plugins/l1/generic-rest-tool/plugin.yaml")
_EXPECTED_REDIRECT_REQUESTS = 6
_EXPECTED_CROSS_ORIGIN_REQUESTS = 2
_EXPECTED_AUDITED_REDIRECTS = 5
_EXPECTED_REDIRECT_STATUS_REQUESTS = 2
_SECOND_HOP_SEND = 2
_MAX_AUDIT_QUEUE = 32
_RENDERER_LIMITS = RendererLimits()
_TRANSPORT_ENTRY_WAIT_SECONDS = (
    _RENDERER_LIMITS.wall_time_seconds
    + _RENDERER_LIMITS.queue_wait_seconds
    + 5.0  # protocol cleanup budget
)
_REDIRECT_STATUS = 307
_UPSTREAM_UNAVAILABLE = 503
POST_MANIFEST = """schema: ars.l1.generic-rest-tool/v1
plugin_id: generic-rest-tool
input:
  required: [item_id]
  properties:
    item_id: string
operations:
  - id: send
    method: POST
    endpoint: example-api
    path_template: /v1/actions
    query: {}
    headers:
      content-type: application/json
    body_template: '{"id":"placeholder","token":"placeholder"}'
    secrets:
      - reference: body_key
        location: body
        name: body
        prefix: ""
        body_path: [token]
    allowed_statuses: [200]
    output:
      ok: /ok
"""
SIMPLE_MANIFEST = """schema: ars.l1.generic-rest-tool/v1
plugin_id: generic-rest-tool
input: {required: [user_id], properties: {user_id: string}}
operations:
  - {id: check, method: GET, endpoint: example-api, path_template: /v1/actions,
    query: {}, headers: {}, body_template: null, secrets: [], allowed_statuses: [200],
    output: {id: /data/id}}
"""
HEAD_MANIFEST = """schema: ars.l1.generic-rest-tool/v1
plugin_id: generic-rest-tool
input:
  required: [user_id]
  properties:
    user_id: string
operations:
  - id: check
    method: HEAD
    endpoint: example-api
    path_template: /v1/users/{{ input.user_id }}
    query: {}
    headers:
      accept: application/json
    body_template: null
    secrets: []
    allowed_statuses: [200]
    output:
      id: /data/id
"""


class Resolver:
    async def resolve(self, host: str, port: int):
        del port
        return {
            "api.example.test": ("8.8.8.8",),
            "other.example.test": ("1.1.1.1",),
        }[host]


class Secrets:
    async def resolve(self, *, reference: str, context: ToolInvocationContext):
        del reference, context
        return SecretMaterial("s3cret-value")


class Trust:
    def __init__(self) -> None:
        self.allowed = True
        self.raise_error = False
        self.on_check: Callable[[], Awaitable[None]] | None = None
        self.on_check_after = 1
        self.check_calls = 0

    async def check(self, **kwargs):
        del kwargs
        self.check_calls += 1
        if self.raise_error:
            raise RuntimeError("trust secret")
        if self.on_check is not None and self.check_calls >= self.on_check_after:
            callback = self.on_check
            self.on_check = None
            await callback()
        now = datetime.now(UTC)
        decision = (
            TrustDecision.trusted(("anchor",))
            if self.allowed
            else TrustDecision.denied(DecisionCode.ARTIFACT_REVOKED, "revoked")
        )
        return TrustEvidence(decision, 9, now, now + timedelta(minutes=1))


class BrokenSecrets:
    async def resolve(self, *, reference: str, context: ToolInvocationContext):
        del reference, context
        raise RuntimeError("secret provider failure")


class FailingAudit:
    async def emit(self, event):
        del event
        raise RuntimeError("audit unavailable")


class RecordingAudit:
    def __init__(self) -> None:
        self.events = []

    async def emit(self, event) -> None:
        self.events.append(event)


@asynccontextmanager
async def harness(
    handler,
    *,
    manifest: str | None = None,
    limits: EgressLimits | None = None,
    endpoints: tuple[EndpointDefinition, ...] | None = None,
    validate: bool = True,
):
    renderer = L1Renderer()
    await renderer.__aenter__()
    trust = Trust()
    pool = None
    try:
        builder = RevisionBuilder(renderer=renderer)
        built = await builder.build(manifest or PLUGIN.read_text())
        policy = EgressPolicy(
            endpoints
            or (
                EndpointDefinition(
                    "example-api",
                    "https://api.example.test",
                    frozenset({HttpMethod.GET, HttpMethod.HEAD, HttpMethod.POST}),
                ),
                EndpointDefinition(
                    "other-api",
                    "https://other.example.test",
                    frozenset({HttpMethod.GET}),
                ),
            ),
            resolver=Resolver(),
        )
        validated = RevisionValidator().validate(built=built, policy=policy) if validate else built
        now = datetime.now(UTC)
        envelope = RevisionEnvelope(
            revision_id=1,
            artifact_digest=validated.artifact_digest,
            payload=validated.payload,
            trust=TrustEvidence(
                TrustDecision.denied(DecisionCode.POLICY_UNAVAILABLE, "unassessed"),
                0,
                now,
                now + timedelta(seconds=1),
            ),
        )
        registry = InMemoryAtomicHeadRegistry()
        router = RevisionRouter(registry)
        publisher = RevisionPublisher(
            registry=registry,
            router=router,
            trust_gateway=trust,
        )
        published = await publisher.publish(
            plugin_id="generic-rest-tool",
            tenant_id="tenant",
            caller_id="caller",
            envelope=envelope,
            expected_head=None,
        )
        assert published.published
        pool = IsolatedHttpPool(
            client_factory=lambda key, limits: httpx.AsyncClient(
                transport=httpx.MockTransport(handler),
                trust_env=False,
            )
        )
        executor = L1Executor(
            renderer=renderer,
            router=router,
            services=ExecutorServices(trust, Secrets(), NullAuditSink()),
            egress=EgressRuntime(
                "mcp",
                policy,
                pool,
                limits or EgressLimits(total_timeout_seconds=2),
            ),
        )
        yield executor, trust, router, pool
    finally:
        if pool is not None:
            await pool.close()
        await renderer.__aexit__(None, None, None)


def context() -> ToolInvocationContext:
    return ToolInvocationContext(
        tenant_id="tenant",
        caller_id="caller",
        principal_id="principal",
        request_id="request",
        deadline=None,
    )


async def _wait_for_transport_entry[T](started: asyncio.Event, task: asyncio.Task[T]) -> None:
    started_wait = asyncio.create_task(started.wait())
    try:
        done, _ = await asyncio.wait(
            {started_wait, task},
            timeout=_TRANSPORT_ENTRY_WAIT_SECONDS,
            return_when=asyncio.FIRST_COMPLETED,
        )
    finally:
        started_wait.cancel()
        await asyncio.gather(started_wait, return_exceptions=True)
    if not done:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        raise AssertionError(f"transport entry exceeded {_TRANSPORT_ENTRY_WAIT_SECONDS:.1f}s")
    if task in done:
        task.result()
        raise AssertionError("invoke completed before entering transport")
    assert started_wait in done
    assert await started_wait is True
    assert not task.done()


@pytest.mark.asyncio
async def test_fixture_runs_yaml_renderer_egress_and_mcp_envelope_once() -> None:
    observed: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(request)
        return httpx.Response(
            200,
            json={"data": {"id": "u-1", "name": "Ada"}, "hidden": "not exposed"},
        )

    async with harness(handler) as (executor, _, _, _):
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="get_user",
            input_value={"user_id": "u-1", "include": "profile"},
            context=context(),
        )
    assert len(observed) == 1
    request = observed[0]
    assert request.url.path == "/v1/users/u-1"
    assert request.url.params["include"] == "profile"
    assert request.headers["host"] == "api.example.test"
    assert request.headers["authorization"] == "Bearer s3cret-value"
    assert result.structured_content == {"id": "u-1", "name": "Ada"}
    assert result.content[0].text == '{"id":"u-1","name":"Ada"}'
    assert "hidden" not in result.content[0].text


@pytest.mark.asyncio
async def test_cross_origin_redirect_revalidates_and_strips_secret(monkeypatch) -> None:
    observed: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(request)
        if request.headers["host"] == "api.example.test":
            return httpx.Response(
                302,
                headers={"location": "https://other.example.test/v2/users/u-1"},
            )
        assert "authorization" not in request.headers
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(handler) as (executor, _, _, pool):
        real_acquire = pool.acquire
        acquired_hosts: list[str] = []

        async def recording_acquire(key):
            acquired_hosts.append(key.host)
            return await real_acquire(key)

        monkeypatch.setattr(pool, "acquire", recording_acquire)
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="get_user",
            input_value={"user_id": "u-1", "include": "profile"},
            context=context(),
        )
    assert len(observed) == _EXPECTED_CROSS_ORIGIN_REQUESTS
    assert acquired_hosts == ["api.example.test", "other.example.test"]
    assert result.structured_content["id"] == "u-1"


@pytest.mark.asyncio
async def test_redirect_limit_and_current_trust_denial_stop_before_extra_requests() -> None:
    count = 0

    def redirect(request: httpx.Request) -> httpx.Response:
        nonlocal count
        count += 1
        return httpx.Response(307, headers={"location": "/v1/users/u-1"})

    async with harness(redirect) as (executor, trust, _, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        with pytest.raises(ExecutorError) as raised:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert raised.value.code is ExecutorErrorCode.TOO_MANY_REDIRECTS
        await executor.audit_idle()
        assert audit.events[-1].redirects == _EXPECTED_AUDITED_REDIRECTS
        assert audit.events[-1].response_status == _REDIRECT_STATUS
    assert count == _EXPECTED_REDIRECT_REQUESTS

    count = 0

    async with harness(redirect) as (executor, trust, _, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        trust.allowed = False
        with pytest.raises(ExecutorError) as denied:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert denied.value.code is ExecutorErrorCode.TRUST_DENIED
        await executor.audit_idle()
        assert audit.events[-1].outcome == "failed"
    assert count == 0


@pytest.mark.asyncio
async def test_redirect_dns_uses_the_total_deadline() -> None:
    started = asyncio.Event()
    calls = 0

    def redirect(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(302, headers={"location": "https://other.example.test/v1"})

    class SlowRedirectResolver:
        async def resolve(self, host: str, port: int):
            del port
            if host == "other.example.test":
                started.set()
                await asyncio.Event().wait()
            return ("8.8.8.8",)

    limits = EgressLimits(total_timeout_seconds=2)
    async with harness(redirect, limits=limits) as (executor, _, _, _):
        executor.egress.policy._resolver = SlowRedirectResolver()
        with pytest.raises(ExecutorError) as timed_out:
            await asyncio.wait_for(
                executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="get_user",
                    input_value={"user_id": "u-1", "include": "profile"},
                    context=context(),
                ),
                4,
            )
    assert started.is_set()
    assert timed_out.value.code is ExecutorErrorCode.TIMEOUT
    assert not timed_out.value.outcome_unknown
    assert calls == 1


@pytest.mark.asyncio
async def test_redirect_status_is_handled_before_allowed_status_mapping() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                302,
                headers={"location": "https://other.example.test/v1/users/u-1"},
                json={"data": {"id": "redirect-body", "name": "must-not-map"}},
            )
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    manifest = PLUGIN.read_text().replace(
        "      - 200\n",
        "      - 200\n      - 302\n",
    )
    async with harness(handler, manifest=manifest) as (executor, _, _, _):
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="get_user",
            input_value={"user_id": "u-1", "include": "profile"},
            context=context(),
        )
    assert calls == _EXPECTED_REDIRECT_STATUS_REQUESTS
    assert result.structured_content == {"id": "u-1", "name": "Ada"}


@pytest.mark.asyncio
async def test_malformed_redirect_location_is_invalid_response_and_unknown() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(302, headers={"location": "http://[zzz]/"})

    async with harness(handler, manifest=POST_MANIFEST) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as malformed:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="send",
                input_value={"item_id": "a-1"},
                context=context(),
            )
    assert malformed.value.code is ExecutorErrorCode.INVALID_RESPONSE
    assert malformed.value.outcome_unknown


@pytest.mark.asyncio
async def test_non_latin1_secret_header_is_invalid_target() -> None:
    class UnicodeSecrets:
        async def resolve(self, *, reference: str, context: ToolInvocationContext):
            del reference, context
            return SecretMaterial("secret-\U0001f512")

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(handler) as (executor, trust, _, _):
        executor.services = ExecutorServices(trust, UnicodeSecrets(), NullAuditSink())
        with pytest.raises(ExecutorError) as invalid:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
    assert invalid.value.code is ExecutorErrorCode.INVALID_TARGET


@pytest.mark.asyncio
async def test_unexpected_post_response_failure_preserves_outcome_unknown(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"ok": True})

    def unexpected(*args, **kwargs):
        del args, kwargs
        raise RuntimeError("unexpected response processing detail")

    async with harness(handler, manifest=POST_MANIFEST) as (executor, trust, _, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        monkeypatch.setattr(executor_support, "result_from_http", unexpected)
        with pytest.raises(ExecutorError) as failed:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="send",
                input_value={"item_id": "a-1"},
                context=context(),
            )
        await executor.audit_idle()
    assert failed.value.code is ExecutorErrorCode.UNAVAILABLE
    assert failed.value.outcome_unknown
    assert audit.events[-1].outcome == "outcome_unknown"


@pytest.mark.asyncio
async def test_redirect_pre_send_timeout_does_not_fault_pool(monkeypatch) -> None:
    calls = 0
    send_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(302, headers={"location": "/v1/users/u-1"})
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    real_send = executor_runtime.send_once

    async def fail_second_send(request, **kwargs):
        nonlocal send_calls
        send_calls += 1
        if send_calls == _SECOND_HOP_SEND:
            raise EgressError(EgressErrorCode.TIMEOUT)
        return await real_send(request, **kwargs)

    async with harness(handler) as (executor, _, _, pool):
        monkeypatch.setattr(executor_runtime, "send_once", fail_second_send)
        key = PoolKey("mcp", "generic-rest-tool", "caller", "api.example.test")
        with pytest.raises(ExecutorError) as timed_out:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
    assert timed_out.value.code is ExecutorErrorCode.TIMEOUT
    assert not pool.stats(key).faulted


@pytest.mark.asyncio
async def test_secret_reflection_and_invalid_input_do_not_escape() -> None:
    def reflect(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            200,
            json={"data": {"id": "s3cret-value", "name": "Ada"}},
        )

    async with harness(reflect) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as raised:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert raised.value.code is ExecutorErrorCode.SECRET_REFLECTION
        assert "s3cret-value" not in str(raised.value)
        with pytest.raises(ExecutorError) as invalid:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": 1, "include": "profile"},
                context=context(),
            )
        assert invalid.value.code is ExecutorErrorCode.INPUT_INVALID


@pytest.mark.asyncio
async def test_body_secret_is_injected_and_post_revocation_is_outcome_unknown() -> None:
    observed: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    async with harness(handler, manifest=POST_MANIFEST) as (executor, _, _, _):
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="send",
            input_value={"item_id": "a-1"},
            context=context(),
        )
    assert result.structured_content == {"ok": True}
    assert observed == [{"id": "placeholder", "token": "s3cret-value"}]

    started = asyncio.Event()

    async def blocked(request: httpx.Request) -> httpx.Response:
        del request
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async with harness(blocked, manifest=POST_MANIFEST) as (executor, _, router, _):
        task = asyncio.create_task(
            executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="send",
                input_value={"item_id": "a-1"},
                context=context(),
            )
        )
        await _wait_for_transport_entry(started, task)
        await router.revoke("generic-rest-tool")
        with pytest.raises(ExecutorError) as revoked:
            await task
    assert revoked.value.code is ExecutorErrorCode.REVOKED
    assert revoked.value.outcome_unknown


@pytest.mark.asyncio
async def test_post_redirect_drops_body_and_body_secret_without_failing_get() -> None:
    methods: list[str] = []
    bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        bodies.append(request.content)
        if len(methods) == 1:
            return httpx.Response(303, headers={"location": "/v1/actions"})
        return httpx.Response(200, json={"ok": True})

    async with harness(handler, manifest=POST_MANIFEST) as (executor, _, _, _):
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="send",
            input_value={"item_id": "a-1"},
            context=context(),
        )
    assert methods == ["POST", "GET"]
    assert bodies[0]
    assert bodies[1] == b""
    assert result.structured_content == {"ok": True}


@pytest.mark.asyncio
async def test_http_status_body_and_redirect_contract_failures_are_classified() -> None:
    def unavailable(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(503, content=b"private upstream body")

    async with harness(unavailable) as (executor, trust, _, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        with pytest.raises(ExecutorError) as status_error:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        await executor.audit_idle()
    assert status_error.value.code is ExecutorErrorCode.UPSTREAM_STATUS
    assert "private upstream body" not in str(status_error.value)
    assert audit.events[-1].redirects == 0
    assert audit.events[-1].response_status == _UPSTREAM_UNAVAILABLE

    def malformed(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, content=b"not-json")

    async with harness(malformed) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as body_error:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
    assert body_error.value.code is ExecutorErrorCode.INVALID_RESPONSE

    def duplicate_location(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            302,
            headers=[("location", "/v1/one"), ("location", "/v1/two")],
        )

    async with harness(duplicate_location) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as redirect_error:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
    assert redirect_error.value.code is ExecutorErrorCode.INVALID_RESPONSE


@pytest.mark.asyncio
async def test_trust_secret_pool_and_unexpected_runtime_failures_are_sanitized(
    monkeypatch,
) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(handler) as (executor, trust, _, _):
        executor.services = ExecutorServices(trust, Secrets(), FailingAudit())
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="get_user",
            input_value={"user_id": "u-1", "include": "profile"},
            context=context(),
        )
        assert result.structured_content["id"] == "u-1"

        executor.services = ExecutorServices(trust, BrokenSecrets(), NullAuditSink())
        with pytest.raises(ExecutorError) as secret_error:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert secret_error.value.code is ExecutorErrorCode.UNAVAILABLE

        executor.services = ExecutorServices(trust, Secrets(), NullAuditSink())
        trust.raise_error = True
        with pytest.raises(ExecutorError) as trust_error:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert trust_error.value.code is ExecutorErrorCode.TRUST_DENIED
        assert "trust secret" not in str(trust_error.value)

    async def boom(**kwargs):
        del kwargs
        raise RuntimeError("unexpected internal detail")

    async with harness(handler) as (executor, _, _, _):
        monkeypatch.setattr(executor, "_run", boom)
        with pytest.raises(ExecutorError) as runtime_error:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
    assert runtime_error.value.code is ExecutorErrorCode.UNAVAILABLE
    assert "unexpected internal detail" not in str(runtime_error.value)
    assert calls == 1


@pytest.mark.asyncio
async def test_pool_deadline_and_capacity_failures_audit_as_failed_not_unknown() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(handler) as (executor, trust, _, pool):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        key = PoolKey("mcp", "generic-rest-tool", "caller", "api.example.test")
        held = [await pool.acquire(key) for _ in range(pool.limits.max_connections)]
        pool.limits = PoolLimits(acquire_timeout_seconds=1)
        try:
            near_deadline = ToolInvocationContext(
                tenant_id="tenant",
                caller_id="caller",
                principal_id="principal",
                request_id="pool-timeout",
                deadline=asyncio.get_running_loop().time() + 0.5,
            )
            with pytest.raises(ExecutorError) as deadline_error:
                await executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="get_user",
                    input_value={"user_id": "u-1", "include": "profile"},
                    context=near_deadline,
                )
            assert deadline_error.value.code is ExecutorErrorCode.TIMEOUT
            await executor.audit_idle()
            assert audit.events[-1].outcome == "failed"
            assert audit.events[-1].error_code is ExecutorErrorCode.TIMEOUT
        finally:
            for lease in held:
                await lease.release()

        pool.limits = PoolLimits(acquire_timeout_seconds=0.01)
        exhausted = [await pool.acquire(key) for _ in range(pool.limits.max_connections)]
        try:
            with pytest.raises(ExecutorError) as capacity_error:
                await executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="get_user",
                    input_value={"user_id": "u-1", "include": "profile"},
                    context=context(),
                )
            assert capacity_error.value.code is ExecutorErrorCode.UNAVAILABLE
            await executor.audit_idle()
            assert audit.events[-1].outcome == "failed"
        finally:
            for lease in exhausted:
                await lease.release()


@pytest.mark.asyncio
async def test_unavailable_missing_operation_payload_mismatch_and_cancellation() -> None:
    def ok(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(ok) as (executor, _, router, _):
        with pytest.raises(ExecutorError) as missing_operation:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="missing",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert missing_operation.value.code is ExecutorErrorCode.INVALID_CONFIG

        lease = await router.acquire("generic-rest-tool")
        payload = lease.payload
        evidence = lease.trust
        artifact_digest = lease.artifact_digest
        await lease.release()
        await router.registry.compare_and_swap(
            "alias",
            None,
            HeadDescriptor(1, artifact_digest),
        )
        await router.install_verified(
            "alias",
            RevisionEnvelope(
                revision_id=1,
                artifact_digest=artifact_digest,
                payload=payload,
                trust=evidence,
            ),
        )
        with pytest.raises(ExecutorError) as mismatch:
            await executor.invoke(
                plugin_id="alias",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert mismatch.value.code is ExecutorErrorCode.INVALID_CONFIG

        empty_router = RevisionRouter(InMemoryAtomicHeadRegistry())
        unavailable = L1Executor(
            renderer=executor.renderer,
            router=empty_router,
            services=executor.services,
            egress=executor.egress,
        )
        with pytest.raises(ExecutorError) as no_revision:
            await unavailable.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert no_revision.value.code is ExecutorErrorCode.UNAVAILABLE

    started = asyncio.Event()

    async def blocked(request: httpx.Request) -> httpx.Response:
        del request
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async with harness(blocked) as (executor, _, _, _):
        task = asyncio.create_task(
            executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        )
        await _wait_for_transport_entry(started, task)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_cancellation_after_transport_entry_emits_outcome_unknown_audit() -> None:
    started = asyncio.Event()
    calls = 0

    async def blocked(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    audit = RecordingAudit()
    async with harness(blocked, manifest=POST_MANIFEST) as (executor, trust, router, _):
        executor.services = ExecutorServices(trust, Secrets(), audit)
        task = asyncio.create_task(
            executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="send",
                input_value={"item_id": "a-1"},
                context=context(),
            )
        )
        await _wait_for_transport_entry(started, task)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await executor.audit_idle()
        record = router._revisions["generic-rest-tool"][1]
        assert record.leases == 0
        assert calls == 1
        assert len(audit.events) == 1
        assert audit.events[0].outcome == "outcome_unknown"
        assert audit.events[0].error_code is None


@pytest.mark.asyncio
async def test_plaintext_secret_is_rejected_before_network_and_opt_in_allows_it() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        assert json.loads(request.content)["token"] == "s3cret-value"
        calls += 1
        return httpx.Response(200, json={"ok": True})

    plaintext = EndpointDefinition(
        "example-api",
        "http://api.example.test",
        frozenset({HttpMethod.POST}),
    )
    async with harness(
        handler,
        manifest=POST_MANIFEST,
        endpoints=(plaintext,),
        validate=False,
    ) as (executor, _, _, _):

        class NoNetworkResolver:
            async def resolve(self, host: str, port: int):
                del host, port
                raise AssertionError("plaintext secret rejection must precede DNS")

        executor.egress.policy._resolver = NoNetworkResolver()
        with pytest.raises(ExecutorError) as rejected:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="send",
                input_value={"item_id": "a-1"},
                context=context(),
            )
        assert rejected.value.code is ExecutorErrorCode.INVALID_CONFIG
        assert calls == 0

    opted_in = EndpointDefinition(
        "example-api",
        "http://api.example.test",
        frozenset({HttpMethod.POST}),
        allow_plaintext_secrets=True,
    )
    async with harness(
        handler,
        manifest=POST_MANIFEST,
        endpoints=(opted_in,),
    ) as (executor, _, _, _):
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="send",
            input_value={"item_id": "a-1"},
            context=context(),
        )
        assert result.structured_content == {"ok": True}
        assert calls == 1


@pytest.mark.asyncio
async def test_rendered_target_deadline_transport_and_redirect_policy_fail_closed() -> None:
    calls = 0

    def ok(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(ok) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as invalid_target:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "../../", "include": "profile"},
                context=context(),
            )
        assert invalid_target.value.code is ExecutorErrorCode.INVALID_TARGET

        expired = ToolInvocationContext(
            tenant_id="tenant",
            caller_id="caller",
            principal_id="principal",
            request_id="expired",
            deadline=asyncio.get_running_loop().time() - 1,
        )
        with pytest.raises(ExecutorError) as timeout:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=expired,
            )
        assert timeout.value.code is ExecutorErrorCode.TIMEOUT
    assert calls == 0

    def transport_failure(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection reflected-private-data", request=request)

    async with harness(transport_failure) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as transport:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert transport.value.code is ExecutorErrorCode.TRANSPORT_FAILURE
        assert "reflected-private-data" not in str(transport.value)

    def redirect_external(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            302,
            headers={"location": "https://unlisted.example.test/v1"},
        )

    async with harness(redirect_external) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as redirect_policy:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert redirect_policy.value.code is ExecutorErrorCode.POLICY_DENIED


@pytest.mark.asyncio
async def test_pool_wait_uses_the_total_deadline(monkeypatch) -> None:
    async with harness(lambda request: httpx.Response(200)) as (executor, _, _, _):
        target = await executor.egress.policy.validate(
            HttpMethod.GET,
            "https://api.example.test/v1/users/u-1",
        )
        rendered = executor_support.RenderedRequest(HttpMethod.GET, target.requested_url, (), None)

        async def prepared(**kwargs):
            del kwargs
            return rendered, target, {"example_api_key": SecretMaterial("test-secret")}

        async def blocked_acquire(key):
            del key
            await asyncio.Event().wait()

        monkeypatch.setattr(executor_runtime.support, "prepare_request", prepared)
        monkeypatch.setattr(executor.egress.pool, "acquire", blocked_acquire)
        deadline = asyncio.get_running_loop().time() + 0.02
        invocation_context = ToolInvocationContext(
            tenant_id="tenant",
            caller_id="caller",
            principal_id="principal",
            request_id="request",
            deadline=deadline,
        )
        with pytest.raises(ExecutorError) as timed_out:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=invocation_context,
            )
    assert timed_out.value.code is ExecutorErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_revision_acquire_uses_the_total_deadline(monkeypatch) -> None:
    async def blocked_acquire(plugin_id: str):
        del plugin_id
        await asyncio.Event().wait()

    async with harness(lambda request: httpx.Response(200)) as (executor, _, _, _):
        monkeypatch.setattr(executor.router, "acquire", blocked_acquire)
        invocation_context = ToolInvocationContext(
            tenant_id="tenant",
            caller_id="caller",
            principal_id="principal",
            request_id="request",
            deadline=asyncio.get_running_loop().time() + 0.02,
        )
        with pytest.raises(ExecutorError) as timed_out:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=invocation_context,
            )
    assert timed_out.value.code is ExecutorErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_trust_check_uses_the_total_deadline() -> None:
    started = asyncio.Event()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async def slow_trust() -> None:
        started.set()
        await asyncio.Event().wait()

    limits = EgressLimits(total_timeout_seconds=1)
    async with harness(handler, manifest=SIMPLE_MANIFEST, limits=limits) as (executor, trust, _, _):
        trust.on_check = slow_trust
        trust.on_check_after = 2
        with pytest.raises(ExecutorError) as timed_out:
            await asyncio.wait_for(
                executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="check",
                    input_value={"user_id": "u-1"},
                    context=context(),
                ),
                2,
            )
    assert started.is_set()
    assert timed_out.value.code is ExecutorErrorCode.TIMEOUT
    assert not timed_out.value.outcome_unknown
    assert calls == 0


@pytest.mark.asyncio
async def test_hanging_audit_is_bounded_and_does_not_change_result() -> None:
    started = asyncio.Event()
    release_audit = asyncio.Event()

    class HangingAudit:
        async def emit(self, event) -> None:
            del event
            started.set()
            await release_audit.wait()

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    limits = EgressLimits(total_timeout_seconds=1)
    async with harness(handler, manifest=SIMPLE_MANIFEST, limits=limits) as (executor, trust, _, _):
        executor.services = ExecutorServices(trust, Secrets(), HangingAudit())
        result = await asyncio.wait_for(
            executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="check",
                input_value={"user_id": "u-1"},
                context=context(),
            ),
            _TRANSPORT_ENTRY_WAIT_SECONDS,
        )
        assert result.structured_content == {"id": "u-1"}
        await asyncio.wait_for(started.wait(), _TRANSPORT_ENTRY_WAIT_SECONDS)
        assert not release_audit.is_set()
        release_audit.set()
        await executor.audit_idle()
    assert started.is_set()


@pytest.mark.asyncio
async def test_audit_queue_is_bounded_and_reaps_cancelled_tasks() -> None:
    class HangingAudit:
        async def emit(self, event) -> None:
            del event
            await asyncio.Event().wait()

    async with harness(lambda request: httpx.Response(200)) as (executor, trust, router, _):
        await executor.audit_idle()
        executor.services = ExecutorServices(trust, Secrets(), HangingAudit())
        lease = await router.acquire("generic-rest-tool")
        details = executor_support.AuditDetails(
            plugin_id="generic-rest-tool",
            operation_id="get_user",
            outcome="success",
            redirects=0,
            response_status=200,
            error_code=None,
        )
        for _ in range(_MAX_AUDIT_QUEUE + 1):
            executor._audit(context=context(), lease=lease, details=details)
        assert executor._audit_pending == _MAX_AUDIT_QUEUE
        await lease.release()
        await executor.audit_idle()

        cancelled = asyncio.create_task(asyncio.sleep(10))
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        executor._audit_pending = 1
        executor._audit_tasks.add(cancelled)
        executor._finish_audit(cancelled)
        assert executor._audit_pending == 0


@pytest.mark.asyncio
async def test_renderer_failure_and_revocation_before_send_are_stable(monkeypatch) -> None:
    def ok(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    for renderer_code, expected in (
        (ErrorCode.INVALID_CONFIG, ExecutorErrorCode.INVALID_CONFIG),
        (ErrorCode.TIMEOUT, ExecutorErrorCode.UNAVAILABLE),
        (ErrorCode.UNAVAILABLE, ExecutorErrorCode.UNAVAILABLE),
        (ErrorCode.WORKER_CRASHED, ExecutorErrorCode.UNAVAILABLE),
    ):
        async with harness(ok) as (executor, _, _, _):

            async def renderer_failure(*args, renderer_code=renderer_code, **kwargs):
                del args, kwargs
                raise RendererError(renderer_code)

            monkeypatch.setattr(executor.renderer, "render", renderer_failure)
            with pytest.raises(ExecutorError) as render_error:
                await executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="get_user",
                    input_value={"user_id": "u-1", "include": "profile"},
                    context=context(),
                )
            assert render_error.value.code is expected

    async with harness(ok) as (executor, trust, router, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)

        async def revoke() -> None:
            await router.revoke("generic-rest-tool")

        trust.on_check = revoke
        with pytest.raises(ExecutorError) as revoked:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        assert revoked.value.code is ExecutorErrorCode.REVOKED
        assert not revoked.value.outcome_unknown
        await executor.audit_idle()
        assert audit.events[-1].outcome == "failed"

    def ok_post(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"ok": True})

    async with harness(ok_post, manifest=POST_MANIFEST) as (executor, trust, router, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)

        async def revoke_after_response() -> None:
            await router.revoke("generic-rest-tool")

        trust.on_check = revoke_after_response
        trust.on_check_after = 3
        with pytest.raises(ExecutorError) as post_response_revoke:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="send",
                input_value={"item_id": "a-1"},
                context=context(),
            )
        assert post_response_revoke.value.code is ExecutorErrorCode.REVOKED
        assert post_response_revoke.value.outcome_unknown
        await executor.audit_idle()
        assert audit.events[-1].outcome == "outcome_unknown"


@pytest.mark.asyncio
async def test_non_absolute_rendered_path_is_invalid_target_without_network() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"ok": True})

    manifest = PLUGIN.read_text().replace(
        'path_template: "/v1/users/{{ input.user_id }}"',
        "path_template: relative",
    )
    async with harness(handler, manifest=manifest) as (executor, trust, _, _):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        with pytest.raises(ExecutorError) as invalid:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1", "include": "profile"},
                context=context(),
            )
        await executor.audit_idle()
    assert invalid.value.code is ExecutorErrorCode.INVALID_TARGET
    assert calls == 0
    assert audit.events[-1].outcome == "failed"


@pytest.mark.asyncio
async def test_rendered_path_cannot_inject_query_or_fragment() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(handler) as (executor, _, _, _):
        with pytest.raises(ExecutorError) as injected:
            await executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="get_user",
                input_value={"user_id": "u-1?admin=1", "include": "profile"},
                context=context(),
            )
    assert injected.value.code is ExecutorErrorCode.INVALID_TARGET
    assert calls == 0


@pytest.mark.asyncio
async def test_bodyless_head_and_204_success_return_empty_mapping() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"content-encoding": "gzip", "content-length": "2"}
        if request.method == "HEAD":
            return httpx.Response(200, headers=headers)
        return httpx.Response(204, headers=headers)

    bodyless_limits = EgressLimits(max_response_body_bytes=1, total_timeout_seconds=2)
    async with harness(handler, manifest=HEAD_MANIFEST, limits=bodyless_limits) as (
        executor,
        _,
        _,
        _,
    ):
        head_result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="check",
            input_value={"user_id": "u-1"},
            context=context(),
        )
    assert head_result.structured_content == {}

    empty_post = POST_MANIFEST.replace("allowed_statuses: [200]", "allowed_statuses: [204]")
    async with harness(handler, manifest=empty_post, limits=bodyless_limits) as (
        executor,
        _,
        _,
        _,
    ):
        post_result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="send",
            input_value={"item_id": "a-1"},
            context=context(),
        )
    assert post_result.structured_content == {}


@pytest.mark.asyncio
async def test_preflight_steps_share_the_total_deadline(monkeypatch) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async def slow_render(*args, **kwargs):
        del args, kwargs
        await asyncio.Event().wait()

    async with harness(handler) as (executor, _, _, _):
        monkeypatch.setattr(executor.renderer, "render", slow_render)
        deadline = asyncio.get_running_loop().time() + 0.05
        invocation_context = ToolInvocationContext(
            tenant_id="tenant",
            caller_id="caller",
            principal_id="principal",
            request_id="request",
            deadline=deadline,
        )
        with pytest.raises(ExecutorError) as timed_out:
            await asyncio.wait_for(
                executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="get_user",
                    input_value={"user_id": "u-1", "include": "profile"},
                    context=invocation_context,
                ),
                0.5,
            )
    assert timed_out.value.code is ExecutorErrorCode.TIMEOUT
    assert not timed_out.value.outcome_unknown
    assert calls == 0


@pytest.mark.asyncio
async def test_local_request_failure_does_not_poison_partition() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        del request
        calls += 1
        return httpx.Response(200, json={"ok": True})

    key = PoolKey("mcp", "generic-rest-tool", "caller", "api.example.test")
    limits = EgressLimits(max_request_body_bytes=1, total_timeout_seconds=2)
    async with harness(handler, manifest=POST_MANIFEST, limits=limits) as (
        executor,
        trust,
        _,
        pool,
    ):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        for _ in range(2):
            with pytest.raises(ExecutorError) as oversized:
                await executor.invoke(
                    plugin_id="generic-rest-tool",
                    operation_id="send",
                    input_value={"item_id": "a-1"},
                    context=context(),
                )
            assert oversized.value.code is ExecutorErrorCode.REQUEST_TOO_LARGE
            assert not oversized.value.outcome_unknown
            await executor.audit_idle()
            assert audit.events[-1].outcome == "failed"
        assert not pool.stats(key).faulted
    assert calls == 0


@pytest.mark.asyncio
async def test_revocation_before_transport_entry_is_not_outcome_unknown(monkeypatch) -> None:
    started = asyncio.Event()

    async def blocked_before_send(*args, **kwargs):
        del args, kwargs
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(executor_runtime, "send_once", blocked_before_send)
    async with harness(lambda request: httpx.Response(200), manifest=SIMPLE_MANIFEST) as (
        executor,
        trust,
        router,
        _,
    ):
        audit = RecordingAudit()
        executor.services = ExecutorServices(trust, Secrets(), audit)
        render = executor.renderer.render
        delayed = False

        async def delayed_render(*args, **kwargs):
            nonlocal delayed
            if not delayed:
                delayed = True
                # Stay below the production deadline but beyond the old test timeout.
                await asyncio.sleep(1.05)
            return await render(*args, **kwargs)

        monkeypatch.setattr(executor.renderer, "render", delayed_render)
        task = asyncio.create_task(
            executor.invoke(
                plugin_id="generic-rest-tool",
                operation_id="check",
                input_value={"user_id": "u-1"},
                context=context(),
            )
        )
        await _wait_for_transport_entry(started, task)
        assert delayed
        await router.revoke("generic-rest-tool")
        with pytest.raises(ExecutorError) as revoked:
            await task
        await executor.audit_idle()
    assert revoked.value.code is ExecutorErrorCode.REVOKED
    assert not revoked.value.outcome_unknown
    assert audit.events[-1].outcome == "failed"


@pytest.mark.asyncio
async def test_inflight_lease_continues_after_superseding_publish() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, json={"data": {"id": "u-1", "name": "Ada"}})

    async with harness(handler) as (executor, trust, router, _):
        built = await RevisionBuilder(renderer=executor.renderer).build(PLUGIN.read_text())
        validated = RevisionValidator().validate(built=built, policy=executor.egress.policy)
        now = datetime.now(UTC)
        second = RevisionEnvelope(
            revision_id=2,
            artifact_digest=validated.artifact_digest,
            payload=validated.payload,
            trust=TrustEvidence(
                TrustDecision.trusted(("anchor",)),
                10,
                now,
                now + timedelta(minutes=1),
            ),
        )
        publisher = RevisionPublisher(
            registry=router.registry,
            router=router,
            trust_gateway=trust,
        )

        async def publish_second() -> None:
            result = await publisher.publish(
                plugin_id="generic-rest-tool",
                tenant_id="tenant",
                caller_id="caller",
                envelope=second,
                expected_head=1,
            )
            assert result.published

        trust.on_check = publish_second
        trust.on_check_after = 2
        result = await executor.invoke(
            plugin_id="generic-rest-tool",
            operation_id="get_user",
            input_value={"user_id": "u-1", "include": "profile"},
            context=context(),
        )
    assert result.structured_content == {"id": "u-1", "name": "Ada"}
