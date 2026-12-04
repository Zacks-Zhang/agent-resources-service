from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from ars.plugin_runtime.egress_policy import (
    EgressLimits,
    EndpointDefinition,
    HttpMethod,
    PoolKey,
    PoolLimits,
    RawHttpResponse,
    SecretMaterial,
)
from ars.plugin_runtime.l1.executor import (
    ExecutorError,
    ExecutorErrorCode,
    InputFieldType,
    InputSchema,
    L1RevisionPayload,
    McpTextContent,
    ToolInvocationContext,
)
from ars.plugin_runtime.l1.revisions import RevisionEnvelope, TrustEvidence
from ars.plugin_runtime.trust import DecisionCode, TrustDecision


def test_egress_model_validation_and_secret_redaction() -> None:
    assert HttpMethod.GET.has_side_effect is False
    assert HttpMethod.POST.has_side_effect is True
    with pytest.raises(ValueError):
        EndpointDefinition("", "https://api.example.test", frozenset({HttpMethod.GET}))
    with pytest.raises(TypeError):
        EndpointDefinition(
            "api",
            "https://api.example.test",
            cast(Any, frozenset({"GET"})),
        )
    with pytest.raises(TypeError):
        EndpointDefinition(
            "api",
            "https://api.example.test",
            frozenset({HttpMethod.GET}),
            cast(Any, 1),
        )
    with pytest.raises(ValueError):
        RawHttpResponse(99, (), b"")
    with pytest.raises(TypeError):
        RawHttpResponse(200, (), cast(Any, "not-bytes"))
    with pytest.raises(ValueError):
        PoolKey("", "provider", "caller", "api.example.test")
    with pytest.raises(ValueError):
        PoolKey("mcp", "provider", "caller", "")
    with pytest.raises(TypeError):
        EgressLimits(max_redirects=True)
    with pytest.raises(ValueError):
        EgressLimits(max_redirects=0)
    with pytest.raises(ValueError):
        EgressLimits(total_timeout_seconds=math.nan)
    with pytest.raises(ValueError):
        PoolLimits(max_connections=0)
    with pytest.raises(ValueError):
        PoolLimits(max_partitions=0)
    with pytest.raises(ValueError):
        PoolLimits(max_connections=1, max_keepalive_connections=2)
    with pytest.raises(ValueError):
        PoolLimits(acquire_timeout_seconds=-1)
    with pytest.raises(ValueError):
        PoolLimits(acquire_timeout_seconds=0)
    with pytest.raises(ValueError):
        SecretMaterial("")
    secret = SecretMaterial("value")
    assert secret.revealed == "value"
    assert "value" not in repr(secret)
    assert "redacted" in repr(secret)


def test_input_schema_and_executor_model_validation() -> None:
    schema = InputSchema(
        required=("text", "count", "enabled"),
        properties=(
            ("text", InputFieldType.STRING),
            ("count", InputFieldType.INTEGER),
            ("enabled", InputFieldType.BOOLEAN),
        ),
    )
    assert schema.validate({"text": "x", "count": 1, "enabled": True}) == {
        "text": "x",
        "count": 1,
        "enabled": True,
    }
    for invalid in (
        [],
        {},
        {"text": "x"},
        {"text": "x", "count": True, "enabled": True},
        {"text": "x", "count": 1, "enabled": "yes"},
        {"text": "x", "count": 1, "enabled": True, "extra": None},
    ):
        with pytest.raises(ExecutorError) as raised:
            schema.validate(invalid)
        assert raised.value.code is ExecutorErrorCode.INPUT_INVALID
    payload = L1RevisionPayload(plugin_id="plugin", operations=(), input_schema=schema)
    with pytest.raises(ExecutorError):
        payload.operation("missing")
    with pytest.raises(ValueError):
        ToolInvocationContext(
            tenant_id="",
            caller_id="caller",
            principal_id="principal",
            request_id="request",
            deadline=None,
        )
    with pytest.raises(ValueError):
        ToolInvocationContext(
            tenant_id="tenant",
            caller_id="caller",
            principal_id="principal",
            request_id="request",
            deadline=True,
        )
    with pytest.raises(ValueError):
        ToolInvocationContext(
            tenant_id="tenant",
            caller_id="caller",
            principal_id="principal",
            request_id="request",
            deadline=math.inf,
        )
    with pytest.raises(ValueError):
        McpTextContent(type="image")
    with pytest.raises(ValueError):
        ExecutorError(cast(Any, "unknown"))


def test_trust_and_revision_models_validate_time_and_monotonic_identity() -> None:
    now = datetime.now(UTC)
    decision = TrustDecision.trusted(("anchor",))
    with pytest.raises(ValueError):
        TrustEvidence(decision, True, now, now + timedelta(seconds=1))
    with pytest.raises(ValueError):
        TrustEvidence(decision, 1, datetime.now(), now + timedelta(seconds=1))
    with pytest.raises(ValueError):
        TrustEvidence(decision, 1, now, now + timedelta(seconds=61))
    with pytest.raises(ValueError):
        TrustEvidence(decision, 1, now, now)
    evidence = TrustEvidence(decision, 1, now, now + timedelta(seconds=1))
    assert evidence.current(now)
    denied = TrustEvidence(
        TrustDecision.denied(DecisionCode.POLICY_UNAVAILABLE, "denied"),
        1,
        now,
        now + timedelta(seconds=1),
    )
    assert not denied.current(now)
    with pytest.raises(ValueError):
        RevisionEnvelope(True, "sha256:x", object(), evidence)
    with pytest.raises(ValueError):
        RevisionEnvelope(1, "digest", object(), evidence)
