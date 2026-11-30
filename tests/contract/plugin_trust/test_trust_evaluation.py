from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

import pytest

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    PluginTrustEvaluator,
    TrustEvaluation,
    TrustLevel,
)

AT = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
ROOT_FINGERPRINT = "sha256:" + "1" * 64
KEY_A_FINGERPRINT = "sha256:" + "a" * 64
KEY_B_FINGERPRINT = "sha256:" + "b" * 64
KEY_C_FINGERPRINT = "sha256:" + "c" * 64


def _artifact(
    *,
    plugin_id: str = "plugin-a",
    artifact_digest: str = DIGEST_A,
    runtime: str = "L2_APKG",
    signer_key_ids: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "plugin_id": plugin_id,
        "version": "1.0.0",
        "runtime": runtime,
        "spi_major": 1,
        "spi_minor": 0,
        "artifact_digest": artifact_digest,
        "sbom_digest": DIGEST_B,
        "provenance_digest": DIGEST_C,
        "signer_key_ids": signer_key_ids or ["key-a"],
        "signing_time": "2026-11-30T00:00:00Z",
    }


def _policy(scope_type: str, scope_id: str, **options: Any) -> dict[str, Any]:
    allowed_runtime = options.get("allowed_runtime", ["L1_DECLARATIVE", "L2_APKG"])
    algorithms = options.get("algorithms", ["EdDSA", "RSA_PSS_SHA256"])
    required = options.get("required", 1)
    anchors = options.get("anchors", ["key-a", "key-b", "key-c"])
    minimum = options.get("minimum", "REVIEWED_TRUSTED")
    return {
        "policy_id": f"policy-{scope_type.lower()}",
        "policy_version": 1,
        "scope_type": scope_type,
        "scope_id": scope_id,
        "trust_seq": 1,
        "status": "ACTIVE",
        "valid_from": "2026-11-29T00:00:00Z",
        "valid_until": "2026-12-01T00:00:00Z",
        "minimum_trust_level": minimum,
        "allowed_runtime": allowed_runtime,
        "signature_algorithm_allowlist": algorithms,
        "required_signatures": required,
        "allowed_anchor_ids": anchors,
        "signer_anchor_id": "policy-key",
        "policy_digest": "sha256:" + {"SYSTEM": "a", "TENANT": "b", "CALLER": "c"}[scope_type] * 64,
        "policy_signature": "header.payload.signature",
    }


def _anchor(anchor_id: str, fingerprint: str, **options: Any) -> dict[str, Any]:
    parent = options.get("parent", "root")
    state = options.get("state", "ACTIVE")
    scope_type = options.get("scope_type", "SYSTEM")
    scope_id = options.get("scope_id", "SYSTEM")
    revocation_id = options.get("revocation_id")
    return {
        "anchor_id": anchor_id,
        "scope_type": scope_type,
        "scope_id": scope_id,
        "kind": "SIGNING_KEY" if parent is not None else "ROOT",
        "public_key_fingerprint": fingerprint,
        "parent_anchor_id": parent,
        "state": state,
        "not_before": "2026-11-29T00:00:00Z",
        "not_after": "2026-12-01T00:00:00Z",
        "retire_at": "2026-11-30T12:00:00Z" if state == "RETIRING" else None,
        "revocation_id": revocation_id if state == "REVOKED" else None,
    }


def _anchors() -> list[dict[str, Any]]:
    return [
        _anchor("policy-root", "sha256:" + "8" * 64, parent=None),
        _anchor("policy-key", "sha256:" + "9" * 64, parent="policy-root"),
        _anchor("root", ROOT_FINGERPRINT, parent=None),
        _anchor("key-a", KEY_A_FINGERPRINT),
        _anchor("key-b", KEY_B_FINGERPRINT),
        _anchor("key-c", KEY_C_FINGERPRINT),
    ]


def _revocation(subject_type: str, subject_id: str, **options: Any) -> dict[str, Any]:
    scope_type = options.get("scope_type", "SYSTEM")
    scope_id = options.get("scope_id", "SYSTEM")
    plugin_id = options.get("plugin_id")
    artifact_digest = options.get("artifact_digest")
    anchor_fingerprint = options.get("anchor_fingerprint")
    effective_at = options.get("effective_at", "2026-11-30T00:00:00Z")
    trust_seq = options.get("trust_seq", 2)
    return {
        "revocation_id": f"revocation-{scope_type}-{trust_seq}",
        "scope_type": scope_type,
        "scope_id": scope_id,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "plugin_id": plugin_id,
        "artifact_digest": artifact_digest,
        "anchor_fingerprint": anchor_fingerprint,
        "reason": "KEY_COMPROMISE" if subject_type != "ARTIFACT" else "ARTIFACT_COMPROMISE",
        "evidence_ref": f"audit:{subject_type.lower()}:{trust_seq}",
        "recorded_at": effective_at,
        "effective_at": effective_at,
        "trust_seq": trust_seq,
        "request_id": f"request-{scope_type}-{trust_seq}",
        "created_by": "admin-1",
    }


def _evaluate(**options: Any):
    policies = options.get("policies")
    revocations = options.get("revocations")
    signatures = options.get("signatures")
    artifact = options.get("artifact")
    anchors = options.get("anchors")
    tenant = options.get("tenant", "tenant-a")
    caller = options.get("caller", "caller-a")
    trust_level = options.get("trust_level", TrustLevel.REVIEWED_TRUSTED)
    return PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            artifact or _artifact(),
            signatures or [ArtifactSignature("key-a", "EdDSA")],
            policies
            if policies is not None
            else [
                _policy("SYSTEM", "SYSTEM"),
                _policy("TENANT", tenant, allowed_runtime=["L2_APKG"]),
                _policy(
                    "CALLER",
                    caller,
                    allowed_runtime=["L2_APKG"],
                    algorithms=["EdDSA"],
                    anchors=["key-a"],
                ),
            ],
            anchors if anchors is not None else _anchors(),
            revocations or [],
            EvaluationContext(tenant, caller, trust_level, AT),
        )
    )


def test_duplicate_visible_anchor_ids_fail_closed() -> None:
    anchors = [
        *_anchors(),
        _anchor(
            "key-a",
            "sha256:" + "f" * 64,
            scope_type="CALLER",
            scope_id="caller-a",
        ),
    ]

    decision = _evaluate(anchors=anchors)

    assert not decision.allowed
    assert decision.code is DecisionCode.ENVELOPE_INVALID


def test_policy_intersection_allows_only_the_common_runtime_algorithm_and_keys() -> None:
    decision = _evaluate()

    assert decision.allowed
    assert decision.code is DecisionCode.TRUSTED
    assert decision.matched_anchor_ids == ("key-a",)

    l1 = _evaluate(artifact=_artifact(runtime="L1_DECLARATIVE"))
    assert not l1.allowed
    assert l1.code is DecisionCode.RUNTIME_DENIED

    wrong_algorithm = _evaluate(signatures=[ArtifactSignature("key-a", "RSA_PSS_SHA256")])
    assert not wrong_algorithm.allowed
    assert wrong_algorithm.code is DecisionCode.SIGNATURE_DENIED

    disallowed_key = _evaluate(signatures=[ArtifactSignature("key-b", "EdDSA")])
    assert not disallowed_key.allowed
    assert disallowed_key.code is DecisionCode.SIGNATURE_DENIED


@pytest.mark.parametrize(
    ("policies", "code"),
    [
        ([], DecisionCode.POLICY_UNAVAILABLE),
        ([_policy("TENANT", "tenant-a")], DecisionCode.POLICY_UNAVAILABLE),
        (
            [_policy("SYSTEM", "SYSTEM"), _policy("TENANT", "tenant-a", minimum="BUILTIN")],
            DecisionCode.TRUST_LEVEL_DENIED,
        ),
        (
            [_policy("SYSTEM", "SYSTEM", required=2)],
            DecisionCode.SIGNATURE_DENIED,
        ),
        (
            [{**_policy("SYSTEM", "SYSTEM"), "status": "SUSPENDED"}],
            DecisionCode.POLICY_INACTIVE,
        ),
        (
            [{**_policy("SYSTEM", "SYSTEM"), "valid_until": "2026-11-29T23:59:59Z"}],
            DecisionCode.POLICY_INACTIVE,
        ),
    ],
)
def test_missing_or_incompatible_policy_layers_fail_closed(
    policies: list[dict[str, Any]], code: DecisionCode
) -> None:
    decision = _evaluate(policies=policies)

    assert not decision.allowed
    assert decision.code is code


def test_revocations_are_unioned_across_all_applicable_scopes() -> None:
    revocations = [
        _revocation(
            "ARTIFACT",
            "plugin-a",
            scope_type="SYSTEM",
            plugin_id="plugin-a",
            artifact_digest=DIGEST_A,
        ),
        _revocation(
            "ARTIFACT",
            "plugin-a",
            scope_type="TENANT",
            scope_id="tenant-a",
            plugin_id="plugin-a",
            artifact_digest=DIGEST_A,
        ),
        _revocation(
            "ARTIFACT",
            "plugin-a",
            scope_type="CALLER",
            scope_id="caller-a",
            plugin_id="plugin-a",
            artifact_digest=DIGEST_A,
        ),
    ]

    for revocation in revocations:
        decision = _evaluate(revocations=[revocation])
        assert not decision.allowed
        assert decision.code is DecisionCode.ARTIFACT_REVOKED

    other_scope = _revocation(
        "ARTIFACT",
        "plugin-a",
        scope_type="CALLER",
        scope_id="caller-b",
        plugin_id="plugin-a",
        artifact_digest=DIGEST_A,
    )
    assert _evaluate(revocations=[other_scope]).allowed

    other_digest = _revocation(
        "ARTIFACT", "plugin-a", plugin_id="plugin-a", artifact_digest=DIGEST_B
    )
    assert _evaluate(revocations=[other_digest]).allowed


def test_signing_key_revocation_is_threshold_aware() -> None:
    policy = _policy("SYSTEM", "SYSTEM", required=2)
    signatures = [
        ArtifactSignature("key-a", "EdDSA"),
        ArtifactSignature("key-b", "EdDSA"),
    ]
    revoked = _revocation(
        "SIGNING_KEY",
        "key-a",
        anchor_fingerprint=KEY_A_FINGERPRINT,
    )

    one_left = _evaluate(policies=[policy], signatures=[signatures[0]], revocations=[revoked])
    assert not one_left.allowed
    assert one_left.code is DecisionCode.SIGNATURE_DENIED

    replacement = _evaluate(
        policies=[policy],
        signatures=[signatures[1], ArtifactSignature("key-c", "EdDSA")],
        artifact=_artifact(signer_key_ids=["key-b", "key-c"]),
        revocations=[revoked],
    )
    assert replacement.allowed
    assert replacement.matched_anchor_ids == ("key-b", "key-c")


def test_root_revocation_cascades_but_an_unrelated_root_remains_usable() -> None:
    anchors = [
        *_anchors(),
        _anchor("root-2", "sha256:" + "2" * 64, parent=None),
        _anchor("key-d", "sha256:" + "d" * 64, parent="root-2"),
    ]
    policy = _policy("SYSTEM", "SYSTEM", anchors=["key-a", "key-b", "key-d"])
    root_revoked = _revocation("TRUST_ROOT", "root", anchor_fingerprint=ROOT_FINGERPRINT)
    decision = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(signer_key_ids=["key-a", "key-d"]),
            [ArtifactSignature("key-a", "EdDSA"), ArtifactSignature("key-d", "EdDSA")],
            [policy],
            anchors,
            [root_revoked],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )

    assert decision.allowed
    assert decision.matched_anchor_ids == ("key-d",)

    only_cascaded = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            [policy],
            anchors,
            [root_revoked],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    assert not only_cascaded.allowed
    assert only_cascaded.code is DecisionCode.SIGNATURE_DENIED


def test_policy_revocation_and_duplicate_signers_cannot_inflate_threshold() -> None:
    policy = _policy("SYSTEM", "SYSTEM", required=2)
    duplicate = _evaluate(
        policies=[policy],
        signatures=[
            ArtifactSignature("key-a", "EdDSA"),
            ArtifactSignature("key-a", "EdDSA"),
        ],
    )
    assert not duplicate.allowed
    assert duplicate.code is DecisionCode.SIGNATURE_DENIED

    revoked = _revocation("POLICY", "policy-system@1")
    decision = _evaluate(
        policies=[policy],
        signatures=[
            ArtifactSignature("key-a", "EdDSA"),
            ArtifactSignature("key-b", "EdDSA"),
        ],
        revocations=[revoked],
    )
    assert not decision.allowed
    assert decision.code is DecisionCode.POLICY_REVOKED


def test_retiring_key_stops_at_retire_at_and_scope_mismatch_is_rejected() -> None:
    anchors = _anchors()
    anchors[3] = _anchor("key-a", KEY_A_FINGERPRINT, state="RETIRING")

    before = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            [_policy("SYSTEM", "SYSTEM")],
            anchors,
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    after = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            [_policy("SYSTEM", "SYSTEM")],
            anchors,
            [],
            EvaluationContext(
                "tenant-a",
                "caller-a",
                TrustLevel.REVIEWED_TRUSTED,
                datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC),
            ),
        )
    )
    assert before.allowed
    assert not after.allowed

    wrong_system = _policy("SYSTEM", "OTHER")
    decision = _evaluate(policies=[wrong_system])
    assert not decision.allowed
    assert decision.code is DecisionCode.POLICY_UNAVAILABLE


def test_envelope_and_revocation_contracts_are_not_mutated_by_evaluation() -> None:
    artifact = _artifact()
    policies = [
        _policy("SYSTEM", "SYSTEM"),
        _policy("TENANT", "tenant-a"),
        _policy("CALLER", "caller-a"),
    ]
    anchors = _anchors()
    before = deepcopy((artifact, policies, anchors))

    PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            artifact,
            [ArtifactSignature("key-a", "EdDSA")],
            policies,
            anchors,
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )

    assert (artifact, policies, anchors) == before
