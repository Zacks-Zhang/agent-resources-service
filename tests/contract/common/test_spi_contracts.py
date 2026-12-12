from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from ars.contracts.schema import ContractValidationError, validate_contract

ROOT = Path(__file__).resolve().parents[3]
SPI = json.loads((ROOT / "contracts/plugin-spi/common/spi.schema.json").read_text())
DIGEST = "sha256:" + "0123456789abcdef" * 4


def contract(name):
    return {"$defs": SPI["$defs"], "$ref": f"#/$defs/{name}"}


def envelope(**changes):
    value = {
        "schema_version": "ars.spi.v1",
        "invocation_id": "inv-1",
        "tenant_id": "tenant-a",
        "caller_id": "caller-a",
        "principal_id": "principal-a",
        "provider_config_id": "config-a",
        "plugin_id": "plugin-a",
        "provider_revision": 7,
        "runtime": "L2_APKG",
        "trust_level": "UNTRUSTED",
        "operation": "knowledge.search",
        "request_hash": DIGEST,
        "authz_context_hash": DIGEST,
        "deadline": {"deadline_at": "2026-11-21T01:00:00Z"},
        "cancellation": {"cancellation_id": "cancel-1", "cancel_requested": False},
        "traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
        "fencing": {"plugin_instance_id": "instance-a", "boot_epoch": 2, "fencing_epoch": 3},
        "credential_lease": {
            "lease_ref": "lease-a",
            "step_id": "step-1",
            "step_nonce": "nonce-1234567890",
        },
    }
    value.update(changes)
    return value


def capability():
    return {
        "capability_id": "cap-search",
        "operation": "knowledge.search",
        "modes": ["sync", "stream"],
        "read_only": True,
        "supports_cancellation": True,
        "consistency": "eventual",
    }


def conformance():
    return {
        "suite_id": "knowledge-spi",
        "suite_version": "1.0.0",
        "spi_major": 1,
        "spi_minor": 0,
        "provider_revision": 7,
        "artifact_digest": DIGEST,
        "status": "passed",
        "executed_at": "2026-11-21T00:00:00Z",
        "report_ref": "s3://reports/plugin-a/7",
        "report_hash": DIGEST,
    }


def revision(**changes):
    value = {
        "plugin_id": "plugin-a",
        "provider_revision": 7,
        "runtime": "L2_APKG",
        "trust_level": "UNTRUSTED",
        "artifact_digest": DIGEST,
        "config_digest": DIGEST,
        "created_at": "2026-11-21T00:00:00Z",
        "trust_view_revision": 5,
        "state": "ready",
        "credential_kind": "BROKERED_SHORT_TERM",
        "credential_delivery": "EGRESS_PROXY",
        "response_exposure": "RAW_OR_REVERSIBLE",
        "upstream_protocol_owner": "PLUGIN",
        "upstream_sender_constraint": "DPOP",
        "dpop_nonce_policy": {"authorization_server": "OPTIONAL", "resource_server": "REQUIRED"},
    }
    value.update(changes)
    return value


def test_invocation_envelope_is_nonempty_and_supports_verifiable_lease():
    validate_contract(envelope(), SPI)


@pytest.mark.parametrize(
    "field",
    [
        "credential",
        "access_token",
        "assertion",
        "secret",
        "secret_ref",
        "private_key",
        "proof",
        "headers",
        "payload",
    ],
)
def test_envelope_has_no_credential_or_domain_payload_side_channel(field):
    value = envelope()
    value[field] = "forbidden"
    with pytest.raises(ContractValidationError) as caught:
        validate_contract(value, SPI)
    assert caught.value.path == f"$.{field}"


def test_lease_itself_is_closed_to_three_fields():
    value = envelope()
    value["credential_lease"]["access_token"] = "forbidden"
    with pytest.raises(ContractValidationError) as caught:
        validate_contract(value, SPI)
    assert caught.value.path == "$.credential_lease.access_token"
    del value["credential_lease"]["access_token"]
    del value["credential_lease"]["step_nonce"]
    with pytest.raises(ContractValidationError, match="step_nonce"):
        validate_contract(value, SPI)


@pytest.mark.parametrize(
    "change",
    [
        {"runtime": "PROCESS"},
        {"trust_level": "TRUSTED"},
        {"deadline": {"deadline_at": "tomorrow"}},
        {"traceparent": "00-" + "0" * 32 + "-0123456789abcdef-01"},
        {"traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01\n"},
        {"request_hash": True},
        {"provider_revision": 9007199254740992},
        {"extensions": {"access_token": "still forbidden"}},
    ],
)
def test_envelope_rejects_version_trust_deadline_and_core_drift(change):
    with pytest.raises(ContractValidationError):
        validate_contract(envelope(**change), SPI)


def test_capability_backpressure_health_and_error_are_executable_contracts():
    validate_contract(capability(), contract("Capability"))
    validate_contract(
        {"stream_id": "stream-1", "credit": 10, "max_queue_bytes": 4096}, contract("Backpressure")
    )
    validate_contract(
        {"status": "ready", "checked_at": "2026-11-21T00:00:00Z", "provider_revision": 7},
        contract("Health"),
    )
    validate_contract(
        {"code": "outcome_unknown", "message": "reconcile", "retryable": False},
        contract("SpiError"),
    )
    invalid = capability()
    invalid["modes"] = ["sync", "sync"]
    with pytest.raises(ContractValidationError, match="unique"):
        validate_contract(invalid, contract("Capability"))
    with pytest.raises(ContractValidationError):
        validate_contract(
            {"code": "internal", "message": "x", "retryable": True}, contract("SpiError")
        )


def test_audit_event_and_conformance_contracts():
    audit = {
        "audit_id": "audit-1",
        "occurred_at": "2026-11-21T00:00:00Z",
        "tenant_id": "tenant-a",
        "caller_id": "caller-a",
        "principal_id": "principal-a",
        "plugin_id": "plugin-a",
        "provider_revision": 7,
        "invocation_id": "inv-1",
        "action": "knowledge.search",
        "outcome": "succeeded",
        "request_hash": DIGEST,
        "trust_view_revision": 5,
        "trace_id": "0123456789abcdef0123456789abcdef",
    }
    validate_contract(audit, contract("AuditEventMetadata"))
    validate_contract(conformance(), contract("Conformance"))
    invalid = deepcopy(audit)
    invalid["trace_id"] = "not-a-trace"
    with pytest.raises(ContractValidationError):
        validate_contract(invalid, contract("AuditEventMetadata"))


def test_plugin_descriptor_and_provider_revision_contracts():
    descriptor = {
        "plugin_id": "plugin-a",
        "version": "1.2.0",
        "spi_major": 1,
        "spi_minor": 0,
        "resource_kind": "knowledge",
        "runtime": "L2_APKG",
        "trust_level": "UNTRUSTED",
        "artifact_digest": DIGEST,
        "capabilities": [capability()],
        "config_schema_digest": DIGEST,
        "secret_schema_digest": DIGEST,
        "credential_kind": "BROKERED_SHORT_TERM",
        "credential_delivery": "EGRESS_PROXY",
        "response_exposure": "RAW_OR_REVERSIBLE",
        "upstream_protocol_owner": "PLUGIN",
        "target": {"os": "linux", "arch": "x86_64", "libc": "gnu", "python_abi": "cp312"},
        "conformance": conformance(),
    }
    validate_contract(descriptor, contract("PluginDescriptor"))
    validate_contract(revision(), contract("ProviderRevision"))
    invalid = deepcopy(descriptor)
    invalid["spi_major"] = 2
    with pytest.raises(ContractValidationError):
        validate_contract(invalid, contract("PluginDescriptor"))
    invalid["spi_major"] = True
    with pytest.raises(ContractValidationError):
        validate_contract(invalid, contract("PluginDescriptor"))


@pytest.mark.parametrize(
    "value",
    [
        revision(dpop_nonce_policy=None),
        revision(upstream_sender_constraint="MTLS"),
        revision(runtime="BUILTIN"),
        revision(credential_delivery="PLUGIN_MEMORY"),
        revision(credential_kind="NONE"),
        revision(
            credential_kind="NONE", credential_delivery="NONE", upstream_sender_constraint="NONE"
        ),
    ],
)
def test_provider_revision_rejects_unsafe_or_incomplete_combinations(value):
    payload = deepcopy(value)
    if payload.get("dpop_nonce_policy") is None:
        del payload["dpop_nonce_policy"]
    with pytest.raises(ContractValidationError):
        validate_contract(payload, contract("ProviderRevision"))


def test_provider_revision_allows_explicit_none_and_host_adapter_modes():
    none_revision = revision(
        credential_kind="NONE", credential_delivery="NONE", upstream_sender_constraint="NONE"
    )
    del none_revision["dpop_nonce_policy"]
    validate_contract(none_revision, contract("ProviderRevision"))
    host = revision(
        credential_kind="STATIC_LONG_TERM",
        credential_delivery="TRUSTED_ADAPTER",
        response_exposure="NARROW_SCHEMA",
        upstream_protocol_owner="HOST_ADAPTER",
        upstream_sender_constraint="NONE",
    )
    del host["dpop_nonce_policy"]
    validate_contract(host, contract("ProviderRevision"))


def test_reviewed_trusted_plugin_memory_requires_explicit_safe_owner():
    value = revision(
        runtime="L1_DECLARATIVE",
        trust_level="REVIEWED_TRUSTED",
        credential_kind="STATIC_LONG_TERM",
        credential_delivery="PLUGIN_MEMORY",
        response_exposure="NARROW_SCHEMA",
        upstream_protocol_owner="PLUGIN",
        upstream_sender_constraint="NONE",
    )
    del value["dpop_nonce_policy"]
    validate_contract(value, contract("ProviderRevision"))
