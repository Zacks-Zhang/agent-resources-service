"""模型域领域层单元：不可变模型校验、稳定错误、scope、事件脱敏与端口参数对象。"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID

import pytest

from ars.domains.model.domain import (
    MODEL_ADMIN_SCOPE,
    MODEL_CALLER_SCOPE,
    MODEL_EVENT_TYPES,
    AliasNotFound,
    AuthenticationRequired,
    CallerScope,
    CallerScopeMismatch,
    CallerScopeUnavailable,
    CapabilityUnsupported,
    CircuitOpen,
    ExecutionModeUnsupported,
    FinishReason,
    IdempotencyConflict,
    IdempotencyInProgress,
    IdempotencyKeyRequired,
    IdempotencyState,
    InvalidConfig,
    InvalidRequest,
    InvalidUpstreamResponse,
    InvocationStateError,
    InvocationStatus,
    Model,
    ModelAlias,
    ModelAlreadyExists,
    ModelCapabilities,
    ModelEndpoint,
    ModelError,
    ModelInvocation,
    ModelUnavailable,
    OutcomeUnknown,
    PermissionDenied,
    RateLimited,
    RouteCandidate,
    RoutePolicy,
    RouteRevision,
    RouteUnavailable,
    StoredResponse,
    UnsupportedDimensions,
    UpstreamFailed,
    Usage,
    UsageUnavailable,
    alias_aggregate,
    body_digest,
    credential_digest,
    invocation_aggregate,
    model_event,
)
from ars.domains.model.domain import errors as error_module
from ars.domains.model.domain import models as model_module
from ars.domains.model.ports import (
    AdmissionPort,
    AdmissionRequest,
    CircuitPort,
    Clock,
    RenderedResponse,
    RoutePublication,
)
from ars.kernel.events.models import digest

NOW = datetime(2026, 12, 5, 9, 0, tzinfo=UTC)
LATER = NOW + timedelta(seconds=2)
SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-a")
DIGEST = "sha256:" + "a" * 64
CAPABILITIES = ModelCapabilities(
    chat=True,
    tools=False,
    vision=False,
    embedding=False,
    rerank=False,
    json_schema=False,
    stream=False,
)
CAPABILITY_VALUES = {
    name: getattr(CAPABILITIES, name) for name in ModelCapabilities.__dataclass_fields__
}
ENDPOINT = ModelEndpoint(
    endpoint_id="endpoint-1",
    model_id="model-1",
    provider_id="direct-model",
    provider_model_id="upstream-model",
    base_url="https://upstream.example.test/v1",
    secret_ref="env:UPSTREAM_KEY",
    data_region="cn",
)
POLICY = RoutePolicy(allow_failover=True, data_region="cn")
TOTAL_TOKENS = 8
ACCOUNT_DIGEST_LENGTH = 16
CANDIDATE_WEIGHT = 2
RETRY_AFTER_MS = 250
INTERNAL_STATUS = 500
RESERVED_TOKENS = 128
DEADLINE = 12.5
HTTP_MIN = 100


def invocation(**changes: Any) -> ModelInvocation:
    base = ModelInvocation(
        invocation_id=UUID(int=1),
        operation="chat_completions",
        request_hash=DIGEST,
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
    return replace(base, **changes)


def stored(**changes: Any) -> StoredResponse:
    base = StoredResponse(
        operation="chat_completions",
        idempotency_key="key-1",
        request_hash=DIGEST,
        principal_digest=DIGEST,
        state=IdempotencyState.COMPLETED,
        http_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b"{}",
        response_digest=body_digest(b"{}"),
        expires_at=LATER,
    )
    return replace(base, **changes)


def in_progress(**changes: Any) -> StoredResponse:
    return stored(
        **{
            "state": IdempotencyState.IN_PROGRESS,
            "http_status": None,
            "response_headers": {},
            "response_body": b"",
            "response_digest": None,
            **changes,
        }
    )


# ---------- Usage / ModelCapabilities / Model ----------


def test_usage_is_all_known_or_all_unknown_and_never_zero_filled() -> None:
    known = Usage(prompt_tokens=3, completion_tokens=5, total_tokens=TOTAL_TOKENS)
    unknown = Usage.unknown()
    assert known.known and known.total_tokens == TOTAL_TOKENS
    assert not unknown.known and unknown.prompt_tokens is None
    assert Usage.unknown() == unknown


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"prompt_tokens": 1, "completion_tokens": None, "total_tokens": None}, "entirely"),
        ({"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3.0}, "non-negative"),
        ({"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": -1}, "non-negative"),
        ({"prompt_tokens": True, "completion_tokens": 2, "total_tokens": 3}, "non-negative"),
    ],
)
def test_usage_rejects_partial_or_invalid_counts(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Usage(**fields)


@pytest.mark.parametrize("field", list(ModelCapabilities.__dataclass_fields__))
def test_capabilities_require_booleans(field: str) -> None:
    with pytest.raises(TypeError, match=field):
        ModelCapabilities(**{**CAPABILITY_VALUES, field: cast(Any, 1)})


def test_model_validates_identity_limits_and_capabilities() -> None:
    model = Model(
        model_id="model-1",
        display_name="Model 1",
        capabilities=CAPABILITIES,
        max_context_tokens=4096,
        max_output_tokens=512,
    )
    assert model.capabilities is CAPABILITIES
    for changes, error in [
        ({"model_id": "-bad"}, ValueError),
        ({"model_id": 1}, ValueError),
        ({"display_name": " "}, ValueError),
        ({"display_name": "x" * 256}, ValueError),
        ({"display_name": " padded "}, ValueError),
        ({"display_name": "a\x00b"}, ValueError),
        ({"capabilities": object()}, TypeError),
        ({"max_context_tokens": 0}, ValueError),
        ({"max_output_tokens": True}, ValueError),
    ]:
        with pytest.raises(error):  # noqa: PT011 - message not asserted per case
            replace(model, **changes)


# ---------- ModelEndpoint / ModelAlias / RouteRevision ----------


def test_endpoint_hides_secret_in_provider_account() -> None:
    assert ENDPOINT.provider_account == ENDPOINT.provider_account
    assert len(ENDPOINT.provider_account) == ACCOUNT_DIGEST_LENGTH
    assert "UPSTREAM_KEY" not in ENDPOINT.provider_account


@pytest.mark.parametrize(
    "changes",
    [
        {"endpoint_id": "-"},
        {"model_id": ""},
        {"provider_id": None},
        {"provider_model_id": " "},
        {"provider_model_id": "x" * 256},
        {"base_url": "http://upstream.example.test/v1"},
        {"base_url": "https://"},
        {"base_url": "https://user:pw@upstream.example.test/v1"},
        {"base_url": "https://upstream.example.test/v1?x=1"},
        {"base_url": "https://upstream.example.test/v1#frag"},
        {"base_url": 1},
        {"secret_ref": "vault/abc"},
        {"secret_ref": "env:1BAD"},
        {"data_region": "region with space"},
    ],
)
def test_endpoint_rejects_unsafe_values(changes: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        replace(ENDPOINT, **changes)


def test_alias_revision_and_policy_validation() -> None:
    alias = ModelAlias(alias="chat", model_id="model-1", current_revision=0)
    assert alias.current_revision == 0
    for changes in ({"alias": ""}, {"model_id": None}, {"current_revision": -1}):
        with pytest.raises(ValueError):
            replace(alias, **changes)
    assert RouteCandidate(endpoint_id="endpoint-1", weight=1).weight == 1
    for changes in ({"endpoint_id": "x y"}, {"weight": 0}, {"weight": True}):
        with pytest.raises(ValueError):
            replace(RouteCandidate(endpoint_id="endpoint-1", weight=1), **changes)
    for bad_policy in ({"allow_failover": 1}, {"data_region": ""}):
        with pytest.raises((TypeError, ValueError)):
            replace(POLICY, **bad_policy)


def test_route_revision_requires_candidates_policy_and_aware_timestamp() -> None:
    revision = RouteRevision(
        alias="chat",
        revision=1,
        model_id="model-1",
        candidates=(RouteCandidate(endpoint_id="endpoint-1", weight=CANDIDATE_WEIGHT),),
        policy=POLICY,
        published_at=NOW,
    )
    assert revision.candidates[0].weight == CANDIDATE_WEIGHT
    for changes, error in [
        ({"revision": 0}, ValueError),
        ({"candidates": ()}, ValueError),
        ({"candidates": (object(),)}, TypeError),
        ({"policy": None}, TypeError),
        ({"published_at": datetime(2026, 12, 5)}, ValueError),
    ]:
        with pytest.raises(error):
            replace(revision, **changes)


# ---------- ModelInvocation ----------


def test_prepared_invocation_carries_no_terminal_fields() -> None:
    prepared = invocation()
    assert prepared.status is InvocationStatus.PREPARED
    assert prepared.usage.known is False
    for changes in ({"completed_at": LATER}, {"error_code": "upstream_failed"}):
        with pytest.raises(ValueError, match="prepared"):
            invocation(**changes)


def test_terminal_invocation_requires_completion_latency_and_error_consistency() -> None:
    done = invocation(
        status=InvocationStatus.SUCCEEDED,
        route_revision=1,
        endpoint_id="endpoint-1",
        provider_model_id="upstream-model",
        provider_request_id="req-1",
        finish_reason=FinishReason.STOP,
        latency_ms=12,
        completed_at=LATER,
    )
    assert done.finish_reason is FinishReason.STOP
    failed = replace(
        done,
        status=InvocationStatus.FAILED,
        error_code="upstream_failed",
        finish_reason=None,
    )
    assert failed.error_code == "upstream_failed"
    for changes, message in [
        ({"completed_at": None}, "terminal"),
        ({"latency_ms": None}, "terminal"),
        ({"completed_at": datetime(2026, 12, 5)}, "timezone-aware"),
        ({"error_code": "upstream_failed"}, "exactly"),
        ({"status": InvocationStatus.FAILED}, "exactly"),
        ({"status": InvocationStatus.OUTCOME_UNKNOWN, "error_code": "bad code"}, "identifier"),
        ({"latency_ms": -1}, "non-negative"),
        ({"route_revision": 0}, "positive"),
        ({"endpoint_id": " "}, "endpoint_id"),
        ({"finish_reason": "stop"}, "FinishReason"),
    ]:
        with pytest.raises((ValueError, TypeError), match=message):
            replace(done, **changes)


def test_invocation_rejects_invalid_identity_fields() -> None:
    for changes, error in [
        ({"invocation_id": "not-a-uuid"}, TypeError),
        ({"operation": "op with space"}, ValueError),
        ({"request_hash": "md5:abc"}, ValueError),
        ({"alias": ""}, ValueError),
        ({"status": "prepared"}, TypeError),
        ({"usage": None}, TypeError),
        ({"created_at": NOW.replace(tzinfo=None)}, ValueError),
    ]:
        with pytest.raises(error):
            invocation(**changes)


# ---------- StoredResponse ----------


def test_in_progress_record_uses_expires_at_as_lease() -> None:
    record = in_progress()
    assert record.state is IdempotencyState.IN_PROGRESS and record.expires_at == LATER
    for changes in (
        {"http_status": 200},
        {"response_digest": DIGEST},
        {"response_headers": {"content-type": "application/json"}},
        {"response_body": b"{}"},
        {"expires_at": None},
        {"expires_at": NOW.replace(tzinfo=None)},
    ):
        with pytest.raises(ValueError):
            in_progress(**changes)


def test_completed_record_must_match_body_digest_and_carry_expiry() -> None:
    assert stored().response_digest == body_digest(b"{}")
    for changes, message in [
        ({"http_status": None}, "HTTP status"),
        ({"http_status": 99}, "HTTP status"),
        ({"http_status": True}, "HTTP status"),
        ({"response_digest": DIGEST}, "digest"),
        ({"expires_at": None}, "expires_at"),
    ]:
        with pytest.raises(ValueError, match=message):
            stored(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"operation": "op with space"},
        {"idempotency_key": ""},
        {"idempotency_key": "has space"},
        {"idempotency_key": "k" * 256},
        {"request_hash": "sha256:short"},
        {"principal_digest": None},
        {"state": "completed"},
        {"response_headers": {"Content-Type": "application/json"}},
        {"response_headers": {"bad name": "x"}},
        {"response_headers": {1: "x"}},
        {"response_headers": {"content-type": 1}},
        {"response_body": "{}"},
    ],
)
def test_stored_response_rejects_invalid_records(changes: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        stored(**changes)


# ---------- errors ----------


def test_error_classification_is_stable_and_sanitized() -> None:
    expected = {
        InvalidRequest: (400, "invalid_request", False),
        AuthenticationRequired: (401, "authentication_required", False),
        CallerScopeMismatch: (403, "caller_scope_mismatch", False),
        PermissionDenied: (403, "permission_denied", False),
        CallerScopeUnavailable: (503, "caller_scope_unavailable", True),
        IdempotencyKeyRequired: (400, "idempotency_key_required", False),
        IdempotencyConflict: (409, "idempotency_key_conflict", False),
        IdempotencyInProgress: (409, "idempotency_in_progress", False),
        ExecutionModeUnsupported: (422, "execution_mode_unsupported", False),
        AliasNotFound: (404, "alias_not_found", False),
        ModelAlreadyExists: (409, "model_already_exists", False),
        CapabilityUnsupported: (422, "capability_unsupported", False),
        UnsupportedDimensions: (400, "unsupported_dimensions", False),
        RouteUnavailable: (503, "route_unavailable", True),
        UpstreamFailed: (502, "upstream_failed", False),
        InvalidUpstreamResponse: (502, "invalid_upstream_response", False),
        UsageUnavailable: (502, "usage_unavailable", False),
        OutcomeUnknown: (503, "outcome_unknown", False),
        InvalidConfig: (503, "invalid_config", False),
        ModelUnavailable: (503, "model_unavailable", True),
        InvocationStateError: (503, "invocation_state_conflict", True),
    }
    for cls, (status, code, retryable) in expected.items():
        error = cls()
        assert isinstance(error, ModelError)
        assert (error.status_code, error.code, error.retryable) == (status, code, retryable)
        assert error.retry_after_ms is None and error.details == {}
        assert repr(error) == f"{cls.__name__}({code!r})"
    assert ModelError().detail == "model error"
    assert ModelError("custom").detail == "custom"


def test_retry_after_errors_require_positive_delay() -> None:
    limited = RateLimited(retry_after_ms=RETRY_AFTER_MS)
    assert limited.retry_after_ms == RETRY_AFTER_MS and limited.retryable
    assert CircuitOpen(retry_after_ms=1000).code == "circuit_open"
    for cls in (RateLimited, CircuitOpen):
        with pytest.raises(ValueError, match="retry_after_ms"):
            cls(retry_after_ms=0)
        with pytest.raises(ValueError, match="retry_after_ms"):
            cls(retry_after_ms=True)


def test_error_detail_and_details_reject_addresses_and_bodies() -> None:
    with pytest.raises(ValueError, match="sanitized"):
        ModelError("see https://secret.example.test/v1")
    for details in (
        {"secret": "x"},
        {"nested": {"token": "x"}},
        {"items": [{"base_url": "https://x"}]},
        {"message": "GET https://internal"},
        {"value": object()},
    ):
        with pytest.raises((ValueError, TypeError)):
            ModelError("ok", details=details)
    with pytest.raises(ValueError, match="retry_after_ms"):
        ModelError("ok", retry_after_ms=-1)
    safe = ModelError("ok", details={"alias": "chat", "count": 2, "flags": [True, None]})
    assert safe.details == {"alias": "chat", "count": 2, "flags": [True, None]}


def test_model_error_base_code() -> None:
    assert ModelError.code == "model_error" and ModelError.status_code == INTERNAL_STATUS
    assert {"secret", "base_url", "messages"} <= error_module.FORBIDDEN_DETAIL_KEYS


# ---------- scope / events ----------


def test_caller_scope_key_and_validation() -> None:
    assert SCOPE.key == ("tenant-1", "caller-a")
    assert MODEL_CALLER_SCOPE == "model:caller" and MODEL_ADMIN_SCOPE == "model:admin"
    for changes in ({"tenant_id": ""}, {"caller_id": "has space"}, {"caller_id": 1}):
        with pytest.raises(ValueError, match="identifier"):
            replace(SCOPE, **changes)


def test_credential_digest_is_deterministic_and_never_keeps_token() -> None:
    first = credential_digest("token-A")
    assert first == credential_digest("token-A") != credential_digest("token-B")
    assert first.startswith("sha256:") and "token-A" not in first
    for bad in ("", "a\x00b", 1):
        with pytest.raises(ValueError, match="raw_credential"):
            credential_digest(cast(str, bad))


def test_model_event_builds_scoped_drafts_without_bodies() -> None:
    for event_type in sorted(MODEL_EVENT_TYPES):
        draft = model_event(
            SCOPE,
            invocation_aggregate("abc"),
            event_type,
            {"alias": "chat", "revision": 1, "candidate_count": 2},
            occurred_at=NOW,
        )
        assert draft.aggregate.domain == "model"
        assert draft.aggregate.tenant_id == "tenant-1"
        assert draft.payload_hash == digest({"alias": "chat", "revision": 1, "candidate_count": 2})
    assert alias_aggregate("chat") == "alias:chat"
    assert invocation_aggregate("x") == "invocation:x"
    with pytest.raises(ValueError, match="unsupported"):
        model_event(SCOPE, "alias:chat", "model.other", {}, occurred_at=NOW)
    for payload in (
        {"content": "secret body"},
        {"nested": {"embedding": [0.1]}},
        {"items": [{"messages": []}]},
    ):
        with pytest.raises(ValueError, match="must not carry"):
            model_event(SCOPE, "alias:chat", "model.invocation_started", payload, occurred_at=NOW)


# ---------- ports ----------


def test_route_publication_validates_before_repository() -> None:
    publication = RoutePublication(
        alias="chat",
        model_id="model-1",
        candidates=(RouteCandidate(endpoint_id="endpoint-1", weight=1),),
        policy=POLICY,
        published_at=NOW,
    )
    assert publication.candidates[0].endpoint_id == "endpoint-1"
    for changes, error in [
        ({"alias": "bad alias"}, ValueError),
        ({"model_id": None}, ValueError),
        ({"candidates": ()}, ValueError),
        ({"candidates": (object(),)}, ValueError),
        ({"policy": object()}, TypeError),
        ({"published_at": NOW.replace(tzinfo=None)}, ValueError),
    ]:
        with pytest.raises(error):
            replace(publication, **changes)


def test_admission_request_validates_every_dimension() -> None:
    request = AdmissionRequest(
        scope=SCOPE,
        alias="chat",
        endpoint_id="endpoint-1",
        provider_account=ENDPOINT.provider_account,
        model_id="model-1",
        request_id="req-1",
        max_completion_tokens=RESERVED_TOKENS,
        deadline=None,
    )
    assert request.max_completion_tokens == RESERVED_TOKENS
    for changes, error in [
        ({"scope": None}, TypeError),
        ({"alias": "bad alias"}, ValueError),
        ({"endpoint_id": ""}, ValueError),
        ({"model_id": " "}, ValueError),
        ({"request_id": "bad id"}, ValueError),
        ({"provider_account": ""}, ValueError),
        ({"provider_account": "x" * 129}, ValueError),
        ({"max_completion_tokens": 0}, ValueError),
        ({"max_completion_tokens": True}, ValueError),
        ({"deadline": True}, ValueError),
    ]:
        with pytest.raises(error):
            replace(request, **changes)
    assert replace(request, deadline=DEADLINE).deadline == DEADLINE


def test_rendered_response_keeps_original_bytes_and_whitelisted_headers() -> None:
    rendered = RenderedResponse(status_code=200, body=b"{}", headers={"content-type": "a"})
    assert rendered.headers == {"content-type": "a"}
    for changes in (
        {"status_code": True},
        {"status_code": 99},
        {"body": "{}"},
        {"headers": {"X-Should-Retry": "false"}},
        {"headers": {"bad name": "x"}},
        {"headers": {"content-type": 1}},
    ):
        with pytest.raises((ValueError, TypeError)):
            replace(rendered, **changes)


def test_runtime_ports_are_structural() -> None:
    class FakeClock:
        def now(self) -> datetime:
            return NOW

        def monotonic(self) -> float:
            return 1.0

    class FakeAdmission:
        async def admit(self, request: AdmissionRequest) -> Any:
            return None

    assert isinstance(FakeClock(), Clock)
    assert isinstance(FakeAdmission(), AdmissionPort)
    assert not isinstance(FakeAdmission(), CircuitPort)
    assert model_module.IDEMPOTENCY_KEY.fullmatch("a.b:c-1")
    assert not model_module.IDEMPOTENCY_KEY.fullmatch("a b")
    assert model_module.SECRET_REF.fullmatch("env:NAME_1")
    assert not model_module.SECRET_REF.fullmatch("file:/x")
    assert model_module.HEADER_NAME.fullmatch("x-should-retry")
    assert model_module.PROBLEM_STATUS[0] == HTTP_MIN


def test_helper_branches_for_text_identifier_and_digest() -> None:
    for value in (1, "", "-bad"):
        with pytest.raises(ValueError):
            model_module._identifier(cast(str, value), "field")
    for value in (1, "", " padded ", "a\x00b", "x" * 3):
        with pytest.raises(ValueError):
            model_module._text(cast(str, value), "field", limit=2)
    for value in (1, "sha256:zz"):
        with pytest.raises(ValueError):
            model_module._digest(cast(str, value), "field")
    for value in (True, 1.0, 0):
        with pytest.raises(ValueError):
            model_module._positive(cast(int, value), "field")
    for value in (False, -1):
        with pytest.raises(ValueError):
            model_module._nonnegative(cast(int, value), "field")
    for value in (1, None, NOW.replace(tzinfo=None)):
        with pytest.raises(ValueError):
            model_module._aware(cast(datetime, value), "field")
    with pytest.raises(TypeError):
        model_module._instance(object(), Model, "field")
    with pytest.raises(ValueError):
        model_module._https_url(cast(str, 1))
