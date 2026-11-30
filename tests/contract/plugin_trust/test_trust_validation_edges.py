from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, cast

import pytest
from contract.plugin_trust.test_trust_evaluation import (
    AT,
    ArtifactSignature,
    EvaluationContext,
    TrustEvaluation,
    TrustLevel,
    _anchor,
    _anchors,
    _artifact,
    _policy,
    _revocation,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from ars.plugin_runtime.trust import (
    DecisionCode,
    EventStatus,
    MutationMetadata,
    PluginTrustEvaluator,
    RevocationIndex,
    TrustContractError,
    TrustEventConsumer,
    TrustScope,
    TrustUnavailable,
    TrustViewGuard,
)
from ars.plugin_runtime.trust import contracts as trust_contracts
from ars.plugin_runtime.trust._mutation_store import MutationCommand, TrustMutationStore
from ars.plugin_runtime.trust._view_builder import ViewBuilder
from ars.plugin_runtime.trust.errors import RegistryIntegrityError
from ars.plugin_runtime.trust.evaluation import _chain, _strings, _timestamp
from ars.plugin_runtime.trust.view import _ConsumerScope
from ars.plugin_runtime.trust.view import _timestamp as view_timestamp

EXPECTED_POLICY_VERSION = 2


class RaisingVerifier:
    def verify_registry_view(self, payload: dict, signature: str) -> bool:
        raise RuntimeError("secret verifier detail")

    def verify_policy(self, policy: dict, signer_anchor_id: str, signature: str) -> bool:
        return True


def test_value_objects_reject_empty_and_naive_inputs() -> None:
    with pytest.raises(ValueError):
        TrustScope("SYSTEM", "")
    with pytest.raises(ValueError):
        ArtifactSignature("", "EdDSA")
    with pytest.raises(ValueError):
        ArtifactSignature("key", "")
    with pytest.raises(ValueError):
        EvaluationContext("", "caller", TrustLevel.REVIEWED_TRUSTED, AT)
    with pytest.raises(ValueError):
        EvaluationContext(
            "tenant",
            "caller",
            TrustLevel.REVIEWED_TRUSTED,
            datetime(2026, 11, 30),
        )
    with pytest.raises(ValueError):
        MutationMetadata("", "actor", AT)
    with pytest.raises(ValueError):
        MutationMetadata("request", "actor", datetime(2026, 11, 30))


def test_contract_loader_rejects_non_dict_schema_and_value(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_contracts.schema.cache_clear()
    (tmp_path / "bad.schema.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(trust_contracts, "SCHEMA_ROOT", tmp_path)
    with pytest.raises(TrustContractError):
        trust_contracts.schema("bad")
    with pytest.raises(TrustContractError):
        trust_contracts.validate_named("any-kind", [])
    trust_contracts.schema.cache_clear()


def test_policy_history_checks_and_integrity_error_are_fixed() -> None:
    unsafe = _policy("SYSTEM", "SYSTEM", required=2, anchors=["key-a"])
    with pytest.raises(TrustContractError, match="plugin-trust-policy rejected"):
        trust_contracts.validate_policy(unsafe)
    assert str(RegistryIntegrityError()) == "trust registry integrity failure"
    assert str(RegistryIntegrityError("23505")) == "trust registry integrity failure [23505]"


def test_internal_timestamp_and_string_parsers_fail_closed() -> None:
    with pytest.raises(TrustContractError):
        _timestamp(1)
    with pytest.raises(TrustContractError):
        _strings("not-a-list")
    with pytest.raises(TrustContractError):
        _strings(["valid", 1])


def test_evaluation_rejects_staged_cyclic_and_out_of_scope_chains() -> None:
    staged = _anchors()
    staged[3] = _anchor("key-a", "sha256:" + "a" * 64, state="STAGED")
    staged_decision = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            _policies(),
            staged,
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    assert staged_decision.code is DecisionCode.SIGNATURE_DENIED

    cyclic = _anchors()
    cyclic[1] = _anchor("policy-key", "sha256:" + "9" * 64, parent="key-a")
    cyclic[3] = _anchor("key-a", "sha256:" + "a" * 64, parent="policy-key")
    cyclic_decision = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            _policies(),
            cyclic,
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    assert cyclic_decision.code is DecisionCode.SIGNATURE_DENIED

    out_of_scope = _anchors()
    out_of_scope[3] = _anchor(
        "key-a",
        "sha256:" + "a" * 64,
        scope_type="CALLER",
        scope_id="caller-b",
    )
    out_of_scope_decision = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            _policies(),
            out_of_scope,
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    assert out_of_scope_decision.code is DecisionCode.SIGNATURE_DENIED


def _policies() -> list[dict]:
    return [
        _policy("SYSTEM", "SYSTEM"),
        _policy("TENANT", "tenant-a", allowed_runtime=["L2_APKG"]),
        _policy(
            "CALLER",
            "caller-a",
            allowed_runtime=["L2_APKG"],
            algorithms=["EdDSA"],
            anchors=["key-a"],
        ),
    ]


def test_policy_without_end_and_latest_duplicate_version_selection() -> None:
    policy = {**_policy("SYSTEM", "SYSTEM"), "valid_until": None}
    decision = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            [policy],
            _anchors(),
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    assert decision.allowed
    old = _policy("SYSTEM", "SYSTEM")
    new = {**old, "policy_version": 2, "supersedes_revision": 1, "status": "SUSPENDED"}
    assert ViewBuilder._policy_digests([new, old])[0]["policy_version"] == EXPECTED_POLICY_VERSION


def _view_data(revision: int = 2):
    index = RevocationIndex.build(
        [
            _revocation(
                "ARTIFACT", "plugin-a", plugin_id="plugin-a", artifact_digest="sha256:" + "a" * 64
            )
        ],
        revision,
    )
    view = {
        "view_schema_version": 1,
        "view_revision": revision,
        "issued_at": AT.isoformat().replace("+00:00", "Z"),
        "expires_at": (AT + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "policy_digests": [
            {"policy_id": "p", "policy_version": 1, "policy_digest": "sha256:" + "b" * 64}
        ],
        "anchor_states": [
            {"anchor_id": "root", "public_key_fingerprint": "sha256:" + "1" * 64, "state": "ACTIVE"}
        ],
        "revocation_watermark": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "revocation_index_ref": index.ref,
        "revocation_index_digest": index.digest,
        "registry_signature": "header.payload.signature",
    }
    return index, view


class ValidVerifier:
    def verify_registry_view(self, payload: dict, signature: str) -> bool:
        return True

    def verify_policy(self, policy: dict, signer_anchor_id: str, signature: str) -> bool:
        return True


def test_view_revision_timestamp_contract_and_verifier_exceptions_fail_closed() -> None:
    with pytest.raises(ValueError):
        RevocationIndex.build([], 0)
    index, view = _view_data()
    with pytest.raises(TrustUnavailable, match="view contract"):
        TrustViewGuard(ValidVerifier()).accept(cast(dict[str, Any], []), index, 0, AT)
    with pytest.raises(TrustUnavailable, match="revision"):
        TrustViewGuard(ValidVerifier()).accept(view, RevocationIndex.build([], 3), 0, AT)
    with pytest.raises(TrustUnavailable, match="signature"):
        TrustViewGuard(RaisingVerifier()).accept(view, index, 0, AT)
    for invalid in (1, "not-a-time", "2026-11-30T00:00:00"):
        with pytest.raises(TrustUnavailable, match="timestamp"):
            view_timestamp(invalid)


def test_revocation_index_verification_invalidates_changed_content() -> None:
    index, _ = _view_data()
    changed = replace(index, digest="sha256:" + "0" * 64)
    with pytest.raises(TrustUnavailable, match="digest"):
        changed.verify()


def test_consumer_observe_and_stale_private_classification() -> None:
    consumer = TrustEventConsumer()
    for value in (0, -1, True):
        with pytest.raises(TrustUnavailable):
            consumer.observe_view(value)
    event = {
        "schema_version": 1,
        "event_id": "old",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "trust_seq": 1,
        "trust_view_revision": 2,
        "subject_type": "ARTIFACT",
        "subject_id": "plugin",
        "reason": "ARTIFACT_COMPROMISE",
        "effective_at": "2026-11-30T00:00:00Z",
        "evidence_ref": "audit:old",
    }
    state = _ConsumerScope(last_applied=2)
    classified = consumer._classify(state, event)
    assert classified is not None
    assert classified.status is EventStatus.STALE


def test_latest_policy_keeps_newer_when_lower_version_follows() -> None:
    old = _policy("SYSTEM", "SYSTEM")
    new = {**old, "policy_version": 2, "supersedes_revision": 1}
    decision = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            [new, old],
            _anchors(),
            [],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    assert decision.allowed


def test_non_root_anchor_without_parent_cannot_complete_chain() -> None:
    terminal = {
        **_anchor("key", "sha256:" + "a" * 64, parent=None),
        "kind": "SIGNING_KEY",
    }
    assert _chain("key", {"key": terminal}, AT, set()) is None


class _Nested:
    async def __aenter__(self):
        return None

    async def __aexit__(self, exc_type, exc, traceback):
        del exc_type, exc, traceback
        return False


class _FailingSession:
    def begin_nested(self):
        return _Nested()

    async def execute(self, statement, parameters):
        del statement, parameters
        raise SQLAlchemyError("database detail must stay private")


@pytest.mark.asyncio
async def test_mutation_store_wraps_sql_error_without_detail() -> None:
    store = TrustMutationStore(
        cast(AsyncSession, _FailingSession()),
        ValidVerifier(),
        cast(ViewBuilder, object()),
    )
    with pytest.raises(RegistryIntegrityError) as caught:
        await store.execute(
            {"scope_type": "SYSTEM", "scope_id": "SYSTEM"},
            MutationCommand("ANCHOR", "request", "actor", AT, None, "audit:request"),
        )
    assert "database detail" not in str(caught.value)
