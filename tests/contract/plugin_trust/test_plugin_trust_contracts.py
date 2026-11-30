import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.plugin_trust import plugin_artifact_envelope_digest, validate_policy
from ars.contracts.schema import ContractValidationError, validate_contract

ROOT = Path(__file__).parents[3]
SCHEMAS = ROOT / "contracts/plugin-trust"
GOLDEN = json.loads((SCHEMAS / "golden/digests.json").read_text(encoding="utf-8"))
MAX_POLICY_REVISION = 9_007_199_254_740_991
REGISTRY_DOC = ROOT / "docs/protocols/plugin-trust/registry-v1.md"
DOCS_TRUTH_FILES = (
    REGISTRY_DOC,
    ROOT / "docs/protocols/plugin-trust/contracts.md",
    ROOT / "CHANGELOG.md",
)


def _digest(character: str) -> str:
    return f"sha256:{character * 64}"


def _schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _valid(name: str, value: Any) -> None:
    validate_contract(value, _schema(name))


def _invalid(name: str, value: Any) -> None:
    with pytest.raises(ContractValidationError):
        _valid(name, value)


def _policy() -> dict[str, Any]:
    return {
        "policy_id": "policy-system",
        "policy_version": 1,
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "trust_seq": 1,
        "status": "ACTIVE",
        "valid_from": "2026-11-21T00:00:00Z",
        "valid_until": None,
        "minimum_trust_level": "REVIEWED_TRUSTED",
        "allowed_runtime": ["L1_DECLARATIVE", "L2_APKG"],
        "signature_algorithm_allowlist": ["EdDSA"],
        "required_signatures": 1,
        "allowed_anchor_ids": ["root-1"],
        "signer_anchor_id": "root-1",
        "policy_digest": _digest("a"),
        "policy_signature": "header.payload.signature",
    }


def _anchor() -> dict[str, Any]:
    return {
        "anchor_id": "root-1",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "kind": "ROOT",
        "public_key_fingerprint": _digest("b"),
        "parent_anchor_id": None,
        "state": "ACTIVE",
        "not_before": "2026-11-21T00:00:00Z",
        "not_after": "2027-11-21T00:00:00Z",
        "retire_at": None,
        "revocation_id": None,
    }


def _revocation() -> dict[str, Any]:
    return {
        "revocation_id": "revocation-1",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "subject_type": "ARTIFACT",
        "subject_id": "plugin-a",
        "plugin_id": "plugin-a",
        "artifact_digest": _digest("c"),
        "anchor_fingerprint": None,
        "reason": "ARTIFACT_COMPROMISE",
        "evidence_ref": "audit:revocation-1",
        "recorded_at": "2026-11-21T10:00:00Z",
        "effective_at": "2026-11-21T10:00:00Z",
        "trust_seq": 2,
        "request_id": "request-1",
        "created_by": "admin-1",
    }


def _view() -> dict[str, Any]:
    return {
        "view_schema_version": 1,
        "view_revision": 2,
        "issued_at": "2026-11-21T10:00:00Z",
        "expires_at": "2026-11-21T10:01:00Z",
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "policy_digests": [
            {"policy_id": "policy-system", "policy_version": 1, "policy_digest": _digest("a")}
        ],
        "anchor_states": [
            {"anchor_id": "root-1", "public_key_fingerprint": _digest("b"), "state": "ACTIVE"}
        ],
        "revocation_watermark": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "revocation_index_ref": "registry:revocation-index:2",
        "revocation_index_digest": _digest("d"),
        "registry_signature": "header.payload.signature",
    }


def test_policy_schema_and_linear_history() -> None:
    policy = _policy()
    _valid("plugin-trust-policy", policy)
    validate_policy(policy)

    second = {**policy, "policy_version": 2, "supersedes_revision": 1, "trust_seq": 2}
    _valid("plugin-trust-policy", second)
    validate_policy(second)
    _valid("plugin-trust-policy", {**policy, "policy_id": "policy@tenant"})
    boundary = {
        **policy,
        "policy_version": MAX_POLICY_REVISION,
        "supersedes_revision": MAX_POLICY_REVISION - 1,
    }
    _valid("plugin-trust-policy", boundary)
    validate_policy(boundary)
    _invalid(
        "plugin-trust-policy",
        {**boundary, "policy_version": MAX_POLICY_REVISION + 1},
    )
    _invalid("plugin-trust-policy", {**policy, "supersedes_revision": 1})
    _invalid("plugin-trust-policy", {**policy, "policy_version": 2})
    _invalid("plugin-trust-policy", {**policy, "policy_digest": "a" * 64})

    with pytest.raises(ValueError, match="must not supersede"):
        validate_policy({**policy, "supersedes_revision": 1})
    with pytest.raises(ValueError, match="immediately preceding"):
        validate_policy({**second, "supersedes_revision": 3})


def test_policy_signature_threshold_must_be_satisfiable() -> None:
    policy = {**_policy(), "required_signatures": 2}

    _valid("plugin-trust-policy", policy)
    with pytest.raises(ValueError, match="exceed allowed anchors"):
        validate_policy(policy)


def test_root_scope_parent_and_lifecycle_conditions() -> None:
    root = _anchor()
    _valid("plugin-trust-anchor", root)
    _invalid("plugin-trust-anchor", {**root, "scope_type": "TENANT"})
    _invalid("plugin-trust-anchor", {**root, "parent_anchor_id": "root-0"})

    child = {
        **root,
        "anchor_id": "key-1",
        "kind": "SIGNING_KEY",
        "parent_anchor_id": "root-1",
    }
    _valid("plugin-trust-anchor", child)
    _invalid("plugin-trust-anchor", {**child, "parent_anchor_id": None})

    retiring = {**root, "state": "RETIRING", "retire_at": "2026-12-01T00:00:00Z"}
    _valid("plugin-trust-anchor", retiring)
    _invalid("plugin-trust-anchor", {**root, "state": "RETIRING"})

    revoked = {**root, "state": "REVOKED", "revocation_id": "revocation-2"}
    _valid("plugin-trust-anchor", revoked)
    _invalid("plugin-trust-anchor", {**root, "state": "REVOKED"})
    _invalid("plugin-trust-anchor", {**root, "revocation_id": "revocation-2"})


@pytest.mark.parametrize("subject_type", ["SIGNING_KEY", "TRUST_ROOT"])
def test_key_and_root_revocations_require_only_fingerprint(subject_type: str) -> None:
    revocation = {
        **_revocation(),
        "subject_type": subject_type,
        "subject_id": "key-or-root",
        "plugin_id": None,
        "artifact_digest": None,
        "anchor_fingerprint": _digest("e"),
        "reason": "KEY_COMPROMISE" if subject_type == "SIGNING_KEY" else "ROOT_COMPROMISE",
    }
    _valid("plugin-artifact-revocation", revocation)
    _invalid("plugin-artifact-revocation", {**revocation, "anchor_fingerprint": None})
    _invalid(
        "plugin-artifact-revocation",
        {**revocation, "artifact_digest": _digest("c")},
    )


def test_artifact_and_policy_revocation_subject_conditions() -> None:
    artifact = _revocation()
    _valid("plugin-artifact-revocation", artifact)
    _invalid("plugin-artifact-revocation", {**artifact, "plugin_id": None})
    _invalid(
        "plugin-artifact-revocation",
        {**artifact, "anchor_fingerprint": _digest("e")},
    )

    policy = {
        **artifact,
        "subject_type": "POLICY",
        "subject_id": "policy-system@1",
        "plugin_id": None,
        "artifact_digest": None,
        "reason": "POLICY_WITHDRAWAL",
    }
    _valid("plugin-artifact-revocation", policy)
    _invalid("plugin-artifact-revocation", {**policy, "plugin_id": "plugin-a"})
    _invalid("plugin-artifact-revocation", {**artifact, "reason": "UNKNOWN"})


def test_policy_revocation_subject_id_requires_safe_revision() -> None:
    policy = {
        **_revocation(),
        "subject_type": "POLICY",
        "subject_id": "policy-system@1",
        "plugin_id": None,
        "artifact_digest": None,
        "reason": "POLICY_WITHDRAWAL",
    }
    _valid("plugin-artifact-revocation", policy)
    _valid(
        "plugin-artifact-revocation",
        {**policy, "subject_id": f"policy@tenant@{MAX_POLICY_REVISION}"},
    )
    _invalid("plugin-artifact-revocation", {**policy, "subject_id": "policy-system"})
    _invalid(
        "plugin-artifact-revocation",
        {**policy, "subject_id": f"policy-system@{MAX_POLICY_REVISION + 1}"},
    )
    _invalid("plugin-artifact-revocation", {**policy, "subject_id": "policy-system@01"})
    _invalid("plugin-artifact-revocation", {**policy, "subject_id": "policy-system@0"})


def test_trust_event_and_view_are_fully_typed() -> None:
    event = {
        "schema_version": 1,
        "event_id": "event-1",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "trust_seq": 2,
        "trust_view_revision": 2,
        "subject_type": "ARTIFACT",
        "subject_id": "plugin-a",
        "reason": "ARTIFACT_COMPROMISE",
        "effective_at": "2026-11-21T10:00:00Z",
        "evidence_ref": "audit:revocation-1",
    }
    _valid("plugin-trust-event", event)
    _invalid("plugin-trust-event", {**event, "aggregate_seq": 2})
    _invalid("plugin-trust-event", {**event, "trust_seq": 9_007_199_254_740_992})

    policy_event = {
        **event,
        "subject_type": "POLICY",
        "subject_id": "policy-system@1",
        "reason": "POLICY_WITHDRAWAL",
    }
    _valid("plugin-trust-event", policy_event)
    _valid(
        "plugin-trust-event",
        {**policy_event, "subject_id": f"policy@tenant@{MAX_POLICY_REVISION}"},
    )
    _invalid("plugin-trust-event", {**policy_event, "subject_id": "policy-system"})
    _invalid(
        "plugin-trust-event",
        {**policy_event, "subject_id": f"policy-system@{MAX_POLICY_REVISION + 1}"},
    )
    _invalid("plugin-trust-event", {**policy_event, "subject_id": "policy-system@01"})
    for subject_type, subject_id in (("SIGNING_KEY", "key-1"), ("TRUST_ROOT", "root-1")):
        _valid(
            "plugin-trust-event", {**event, "subject_type": subject_type, "subject_id": subject_id}
        )

    view = _view()
    _valid("plugin-trust-view", view)
    _invalid(
        "plugin-trust-view",
        {**view, "scope_revisions": [{**view["scope_revisions"][0], "extra": 1}]},
    )
    _invalid("plugin-trust-view", {**view, "policy_digests": []})
    _invalid("plugin-trust-view", {**view, "registry_signature": "not-a-jws"})
    _invalid("plugin-trust-view", {**view, "revocation_index_digest": "d" * 64})


def test_artifact_envelope_golden_and_external_digest_representation() -> None:
    case = deepcopy(GOLDEN["plugin_artifact_envelope"])
    envelope = case["input"]

    assert canonical_bytes(envelope).decode() == case["canonical"]
    assert plugin_artifact_envelope_digest(envelope) == case["digest"]
    _valid("plugin-artifact-envelope", envelope)
    _invalid("plugin-artifact-envelope", {**envelope, "artifact_digest": "a" * 64})
    _invalid("plugin-artifact-envelope", {**envelope, "artifact_digest": _digest("A")})
    _invalid("plugin-artifact-envelope", {**envelope, "signer_key_ids": []})
    _invalid("plugin-artifact-envelope", {**envelope, "runtime": "BUILTIN"})
    _invalid("plugin-artifact-envelope", {**envelope, "spi_major": 9_007_199_254_740_992})


def test_registry_docs_scope_index_sharing_to_one_revision() -> None:
    text = " ".join(REGISTRY_DOC.read_text(encoding="utf-8").split())
    documents = " ".join(
        " ".join(path.read_text(encoding="utf-8").split()) for path in DOCS_TRUTH_FILES
    )

    assert "跨 revision 仅共享 set content" in text
    assert "index 按 view_revision 分存" in text
    assert "同一 revision 内按完整 F02 payload digest 去重" in text
    for stale_claim in (
        "跨 revision 继续共享 content/index",
        "index payload 与 set content 按 digest 共享",
        "按 digest 共享 index payload/set content",
    ):
        assert stale_claim not in documents
