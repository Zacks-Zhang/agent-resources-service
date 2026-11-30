from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from integration.plugin_trust.runtime import FakeSigner, FakeVerifier, caller_transaction
from sqlalchemy import text

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    IdempotencyConflict,
    MutationMetadata,
    SignatureVerificationError,
    TrustContractError,
    TrustDecisionService,
    TrustLevel,
    TrustRegistry,
    TrustScope,
    TrustUnavailable,
)

AT = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)
EXPECTED_EXTRA_SEQUENCE = 4


def _meta(request_id: str, tenant_id: str | None = None) -> MutationMetadata:
    return MutationMetadata(request_id, "admin-1", AT, tenant_id)


def _anchor(anchor_id: str, fingerprint: str, parent: str | None = None) -> dict[str, Any]:
    return {
        "anchor_id": anchor_id,
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "kind": "ROOT" if parent is None else "SIGNING_KEY",
        "public_key_fingerprint": fingerprint,
        "parent_anchor_id": parent,
        "state": "ACTIVE",
        "not_before": "2026-11-29T00:00:00Z",
        "not_after": "2026-12-01T00:00:00Z",
        "retire_at": None,
        "revocation_id": None,
    }


def _policy(sequence: int, *, required: int = 1) -> dict[str, Any]:
    return {
        "policy_id": "policy-system",
        "policy_version": 1,
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "trust_seq": sequence,
        "status": "ACTIVE",
        "valid_from": "2026-11-29T00:00:00Z",
        "valid_until": "2026-12-01T00:00:00Z",
        "minimum_trust_level": "REVIEWED_TRUSTED",
        "allowed_runtime": ["L2_APKG"],
        "signature_algorithm_allowlist": ["EdDSA"],
        "required_signatures": required,
        "allowed_anchor_ids": ["key-a"],
        "signer_anchor_id": "root",
        "policy_digest": "sha256:" + "a" * 64,
        "policy_signature": "header.payload.signature",
    }


def _revocation(sequence: int, subject_type: str = "ARTIFACT") -> dict[str, Any]:
    artifact = subject_type == "ARTIFACT"
    return {
        "revocation_id": f"revocation-{subject_type}-{sequence}",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "subject_type": subject_type,
        "subject_id": "plugin-a" if artifact else "key-a",
        "plugin_id": "plugin-a" if artifact else None,
        "artifact_digest": "sha256:" + "1" * 64 if artifact else None,
        "anchor_fingerprint": None if artifact else "sha256:" + "2" * 64,
        "reason": "ARTIFACT_COMPROMISE" if artifact else "KEY_COMPROMISE",
        "evidence_ref": f"audit:{sequence}",
        "recorded_at": "2026-11-30T00:00:00Z",
        "effective_at": "2026-11-30T00:00:00Z",
        "trust_seq": sequence,
        "request_id": f"request-revocation-{sequence}",
        "created_by": "admin-1",
    }


def _artifact() -> dict[str, Any]:
    return {
        "plugin_id": "plugin-a",
        "version": "1.0.0",
        "runtime": "L2_APKG",
        "spi_major": 1,
        "spi_minor": 0,
        "artifact_digest": "sha256:" + "1" * 64,
        "sbom_digest": "sha256:" + "3" * 64,
        "provenance_digest": "sha256:" + "4" * 64,
        "signer_key_ids": ["key-a"],
        "signing_time": "2026-11-30T00:00:00Z",
    }


async def _seed(registry: Any) -> None:
    await registry.register_anchor(
        _anchor("root", "sha256:" + "0" * 64),
        _meta("request-root"),
    )
    await registry.register_anchor(
        _anchor("key-a", "sha256:" + "2" * 64, "root"),
        _meta("request-key-a"),
    )
    sequence = await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))
    await registry.register_policy(
        _policy(sequence),
        _meta("request-policy"),
    )


@pytest.mark.asyncio
async def test_registry_persists_fact_event_audit_index_and_signed_view(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        result = await registry.revoke(_revocation(4))
        assert result.replayed is False
        assert result.trust_seq == EXPECTED_EXTRA_SEQUENCE
        context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
        await registry.publish_view(context)
        decision = await TrustDecisionService(session, FakeVerifier()).evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )
        assert not decision.allowed
        assert decision.code is DecisionCode.ARTIFACT_REVOKED

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        counts = (
            await session.execute(
                __import__("sqlalchemy").text(
                    """
                    SELECT
                      (SELECT count(*) FROM plugin_trust.policies),
                      (SELECT count(*) FROM plugin_trust.anchors),
                      (SELECT count(*) FROM plugin_trust.revocations),
                      (SELECT count(*) FROM plugin_trust.events),
                      (SELECT count(*) FROM plugin_trust.audit_records),
                      (SELECT count(*) FROM plugin_trust.outbox),
                      (SELECT count(*) FROM plugin_trust.revocation_index_entries),
                      (SELECT count(*) FROM plugin_trust.views)
                    """
                )
            )
        ).one()
        assert counts == (1, 2, 1, 4, 4, 4, 1, 2)


@pytest.mark.asyncio
async def test_exact_request_replay_is_non_mutating_and_changed_payload_conflicts(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        root = _anchor("root", "sha256:" + "0" * 64)
        first = await registry.register_anchor(root, _meta("same-request"))
        second = await registry.register_anchor(root, _meta("same-request"))
        assert second.replayed is True
        assert second.view_revision == first.view_revision
        with pytest.raises(IdempotencyConflict):
            await registry.register_anchor(
                {**root, "state": "STAGED"},
                _meta("same-request"),
            )


class FailingSigner:
    def sign_view(self, payload: dict[str, Any]) -> str:
        raise RuntimeError("signer secret must never persist")


@pytest.mark.asyncio
async def test_any_registry_write_failure_rolls_back_revision_fact_event_audit_and_view(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        before = (
            await session.execute(
                text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton")
            )
        ).scalar_one()
        registry = TrustRegistry(session, FailingSigner(), FakeVerifier(), now=lambda: AT)
        with pytest.raises(RuntimeError, match="signer"):
            await registry.revoke(_revocation(4))

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        after = (
            await session.execute(
                text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton")
            )
        ).scalar_one()
        assert after == before
        facts = (
            await session.execute(
                text(
                    "SELECT count(*) FROM plugin_trust.revocations "
                    "WHERE revocation_id = 'revocation-ARTIFACT-4'"
                )
            )
        ).scalar_one()
        events = (
            await session.execute(
                text("SELECT count(*) FROM plugin_trust.events WHERE subject_id = 'plugin-a'")
            )
        ).scalar_one()
        assert facts == events == 0


@pytest.mark.asyncio
async def test_registry_rejects_bad_policy_signature_and_scope_sequence(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(valid=False), now=lambda: AT)
        await registry.register_anchor(
            _anchor("root", "sha256:" + "0" * 64),
            _meta("root"),
        )
        with pytest.raises(SignatureVerificationError):
            await registry.register_policy(
                _policy(2),
                _meta("policy"),
            )
        with pytest.raises(TrustContractError):
            await registry.register_anchor(
                {**_anchor("bad", "sha256:" + "6" * 64), "scope_type": "CALLER"},
                _meta("bad-anchor"),
            )


@pytest.mark.asyncio
async def test_published_view_revision_cache_and_verifier_only_evaluation(
    plugin_trust_postgres,
) -> None:
    verifier = FakeVerifier()
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), verifier, now=lambda: AT)
        await _seed(registry)
        await registry.publish_view(context)
        verifier.view_calls = 0
        service = TrustDecisionService(session, verifier)
        first = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )
        assert first.code is DecisionCode.TRUSTED
        calls_after_first_artifact = verifier.view_calls

        assert (
            await service.evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )
        ).code is DecisionCode.TRUSTED
        assert verifier.view_calls == calls_after_first_artifact + 1

        other_digest = _artifact()
        other_digest["artifact_digest"] = "sha256:" + "b" * 64
        assert (
            await service.evaluate(
                artifact=other_digest,
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )
        ).code is DecisionCode.TRUSTED
        assert verifier.view_calls == calls_after_first_artifact + 2

        missing_signature = await service.evaluate(
            artifact=_artifact(),
            signatures=[],
            context=context,
        )
        assert missing_signature.code is DecisionCode.SIGNATURE_DENIED
        lower_level = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=EvaluationContext("tenant-a", "caller-a", TrustLevel.UNTRUSTED, AT),
        )
        assert lower_level.code is DecisionCode.TRUST_LEVEL_DENIED

        await registry.revoke(_revocation(EXPECTED_EXTRA_SEQUENCE))
        await registry.publish_view(context)
        calls_before = verifier.view_calls
        revoked = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )
        assert revoked.code is DecisionCode.ARTIFACT_REVOKED
        assert verifier.view_calls == calls_before + 2


@pytest.mark.asyncio
async def test_view_signature_payload_normalizes_non_utc_time_to_z(plugin_trust_postgres) -> None:
    class CapturingSigner(FakeSigner):
        payload: dict[str, Any] | None = None

        def sign_view(self, payload: dict[str, Any]) -> str:
            self.payload = payload
            return super().sign_view(payload)

    signer = CapturingSigner()
    local_now = datetime(2026, 11, 30, 8, 0, 0, tzinfo=ZoneInfo("Asia/Shanghai"))
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, local_now)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, signer, FakeVerifier(), now=lambda: local_now)
        await _seed(registry)
        await registry.publish_view(context)
        assert signer.payload is not None
        assert signer.payload["issued_at"] == "2026-11-30T00:00:00Z"
        assert signer.payload["expires_at"] == "2026-11-30T00:01:00Z"


@pytest.mark.asyncio
async def test_positive_decision_cache_expires_before_policy_end(
    plugin_trust_postgres,
) -> None:
    policy_end = AT + timedelta(seconds=30)
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await registry.register_anchor(
            _anchor("root", "sha256:" + "0" * 64),
            _meta("short-root"),
        )
        await registry.register_anchor(
            _anchor("key-a", "sha256:" + "2" * 64, "root"),
            _meta("short-key"),
        )
        policy = _policy(3)
        policy["valid_until"] = policy_end.isoformat().replace("+00:00", "Z")
        await registry.register_policy(policy, _meta("short-policy"))
        await registry.publish_view(context)
        service = TrustDecisionService(session, FakeVerifier())
        first = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )
        assert first.code is DecisionCode.TRUSTED
        later = EvaluationContext(
            "tenant-a",
            "caller-a",
            TrustLevel.REVIEWED_TRUSTED,
            AT + timedelta(seconds=31),
        )
        expired = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=later,
        )
        assert expired.code is DecisionCode.POLICY_INACTIVE


@pytest.mark.asyncio
async def test_new_registry_revision_requires_refreshed_caller_view(
    plugin_trust_postgres,
) -> None:
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        await registry.publish_view(context)
        service = TrustDecisionService(session, FakeVerifier())
        assert (
            await service.evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )
        ).code is DecisionCode.TRUSTED
        await registry.revoke(_revocation(EXPECTED_EXTRA_SEQUENCE))
        with pytest.raises(TrustUnavailable, match="stale or corrupt"):
            await service.evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )


@pytest.mark.asyncio
async def test_same_revision_view_can_refresh_before_it_becomes_stale(
    plugin_trust_postgres,
) -> None:
    first_context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    refreshed_at = AT + timedelta(seconds=30)
    later_context = EvaluationContext(
        "tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT + timedelta(seconds=70)
    )
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        first = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(first)
        first_view = await first.publish_view(first_context)
        refreshed = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: refreshed_at)
        second_view = await refreshed.publish_view(later_context)
        assert second_view.view_revision == first_view.view_revision
        decision = await TrustDecisionService(session, FakeVerifier()).evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=later_context,
        )
        assert decision.code is DecisionCode.TRUSTED


@pytest.mark.asyncio
async def test_same_caller_id_in_two_tenants_has_separate_scope_state(
    plugin_trust_postgres,
) -> None:
    caller_id = "shared-caller"
    contexts = {
        "tenant-a": EvaluationContext("tenant-a", caller_id, TrustLevel.REVIEWED_TRUSTED, AT),
        "tenant-b": EvaluationContext("tenant-b", caller_id, TrustLevel.REVIEWED_TRUSTED, AT),
    }
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        for tenant_id in contexts:
            sequence = await registry.next_trust_seq(
                TrustScope("CALLER", caller_id), tenant_id=tenant_id
            )
            policy = _policy(sequence)
            policy.update(
                policy_id=f"policy-{tenant_id}",
                scope_type="CALLER",
                scope_id=caller_id,
                signer_anchor_id="key-a",
                allowed_anchor_ids=["key-a"],
            )
            await registry.register_policy(
                policy,
                MutationMetadata(f"request-{tenant_id}", "admin-1", AT, tenant_id),
            )

        for context in contexts.values():
            await registry.publish_view(context)

        for context in contexts.values():
            decision = await TrustDecisionService(session, FakeVerifier()).evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )
            assert decision.code is DecisionCode.TRUSTED

        for tenant_id in contexts:
            await session.execute(
                text("SELECT set_config('app.tenant_id', :value, true)"), {"value": tenant_id}
            )
            rows = (
                await session.execute(
                    text(
                        "SELECT owner_tenant_id, trust_seq FROM plugin_trust.scope_heads "
                        "WHERE scope_type = 'CALLER' AND scope_id = :caller_id"
                    ),
                    {"caller_id": caller_id},
                )
            ).all()
            assert [tuple(row) for row in rows] == [(tenant_id, 1)]
