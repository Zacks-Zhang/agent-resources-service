from __future__ import annotations

from copy import deepcopy

import pytest
from integration.plugin_trust.runtime import (
    FakeSigner,
    FakeVerifier,
    caller_transaction,
)
from integration.plugin_trust.test_trust_registry import (
    AT,
    _anchor,
    _artifact,
    _meta,
    _policy,
    _revocation,
    _seed,
)
from sqlalchemy import text

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    RegistryIntegrityError,
    SequenceConflict,
    SignatureVerificationError,
    TrustContractError,
    TrustDecisionService,
    TrustLevel,
    TrustRegistry,
    TrustScope,
    TrustUnavailable,
)

EXPECTED_SEED_REVISION = 3
EXPECTED_NEXT_SEQUENCE = 4
EXPECTED_NEXT_MUTATION_SEQUENCE = 5
EXPECTED_AFTER_FIRST_POLICY = 4
EXPECTED_ANCHOR_HISTORY_ROWS = 2


class RaisingPolicyVerifier(FakeVerifier):
    def verify_policy(self, policy, signer_anchor_id, signature) -> bool:
        raise RuntimeError("sensitive verifier failure")


@pytest.mark.asyncio
async def test_registry_rejects_stale_sequence_without_advancing_revision(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        with pytest.raises(SequenceConflict):
            await registry.revoke(_revocation(EXPECTED_SEED_REVISION))
        revision = (
            await session.execute(
                text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton")
            )
        ).scalar_one()
        assert revision == EXPECTED_SEED_REVISION


@pytest.mark.asyncio
async def test_sql_integrity_failure_is_fixed_and_atomic(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        first = _revocation(EXPECTED_NEXT_SEQUENCE)
        await registry.revoke(first)
        duplicate = deepcopy(_revocation(EXPECTED_NEXT_MUTATION_SEQUENCE))
        duplicate["revocation_id"] = first["revocation_id"]
        with pytest.raises(RegistryIntegrityError, match="23505"):
            await registry.revoke(duplicate)
        count = (
            await session.execute(text("SELECT count(*) FROM plugin_trust.revocations"))
        ).scalar_one()
        assert count == 1


@pytest.mark.asyncio
async def test_anchor_identity_is_immutable_across_new_requests(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        root = _anchor("root", "sha256:" + "0" * 64)
        await registry.register_anchor(root, _meta("anchor-one"))
        await registry.register_anchor(root, _meta("anchor-two"))
        count = (
            await session.execute(
                text("SELECT count(*) FROM plugin_trust.anchors WHERE anchor_id = 'root'")
            )
        ).scalar_one()
        assert count == EXPECTED_ANCHOR_HISTORY_ROWS
        with pytest.raises(TrustContractError):
            await registry.register_anchor(
                {**root, "state": "STAGED"},
                _meta("anchor-regression"),
            )
        await registry.register_anchor(
            {
                **root,
                "state": "RETIRING",
                "retire_at": "2026-11-30T12:00:00Z",
            },
            _meta("anchor-retiring"),
        )
        with pytest.raises(TrustContractError):
            await registry.register_anchor(
                {
                    **root,
                    "state": "EXPIRED",
                    "public_key_fingerprint": "sha256:" + "f" * 64,
                },
                _meta("anchor-three"),
            )


@pytest.mark.asyncio
async def test_policy_verifier_exception_never_reaches_registry(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(
            session,
            FakeSigner(),
            RaisingPolicyVerifier(),
            now=lambda: AT,
        )
        with pytest.raises(SignatureVerificationError):
            await registry.register_policy(_policy(1), _meta("raising-policy"))


@pytest.mark.asyncio
async def test_missing_policy_view_fails_closed(plugin_trust_postgres) -> None:
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        with pytest.raises(TrustUnavailable, match="signed view"):
            await registry.publish_view(context)


@pytest.mark.asyncio
async def test_policy_and_anchor_validation_rejects_unknown_parents_and_lineage(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        with pytest.raises(TrustContractError):
            await registry.register_anchor(
                _anchor("orphan", "sha256:" + "o" * 64, "missing"),
                _meta("orphan"),
            )
        await registry.register_anchor(_anchor("root", "sha256:" + "0" * 64), _meta("root"))
        await registry.register_anchor(
            _anchor("key-a", "sha256:" + "2" * 64, "root"),
            _meta("key-a"),
        )
        with pytest.raises(TrustContractError):
            await registry.register_policy(
                {**_policy(1), "signer_anchor_id": "missing"},
                _meta("missing-signer"),
            )
        with pytest.raises(TrustContractError):
            await registry.register_policy(
                {**_policy(1), "allowed_anchor_ids": ["missing"]},
                _meta("missing-allowed"),
            )
        first = _policy(await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM")))
        await registry.register_policy(first, _meta("policy-one"))
        with pytest.raises(TrustContractError):
            await registry.register_policy(
                {**first, "trust_seq": EXPECTED_AFTER_FIRST_POLICY},
                _meta("duplicate-version-one"),
            )
        gap = {
            **first,
            "policy_version": 3,
            "supersedes_revision": 2,
            "trust_seq": EXPECTED_AFTER_FIRST_POLICY,
        }
        with pytest.raises(TrustContractError):
            await registry.register_policy(gap, _meta("policy-version-gap"))


@pytest.mark.asyncio
async def test_key_revocation_requires_exact_registered_anchor(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        invalid = _revocation(
            EXPECTED_NEXT_SEQUENCE,
            "SIGNING_KEY",
        )
        invalid["anchor_fingerprint"] = "sha256:" + "f" * 64
        with pytest.raises(TrustContractError):
            await registry.revoke(invalid)


@pytest.mark.asyncio
async def test_policy_revocation_requires_an_existing_policy_revision(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        invalid = _revocation(EXPECTED_NEXT_SEQUENCE, "POLICY")
        invalid.update(
            subject_id="missing@1",
            plugin_id=None,
            artifact_digest=None,
            anchor_fingerprint=None,
            reason="POLICY_WITHDRAWAL",
        )
        with pytest.raises(TrustContractError):
            await registry.revoke(invalid)

        valid = deepcopy(invalid)
        valid.update(
            revocation_id="policy-revocation",
            request_id="policy-revocation-request",
            subject_id="policy-system@1",
        )
        result = await registry.revoke(valid)
        assert result.trust_seq == EXPECTED_NEXT_SEQUENCE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        (
            "SIGNING_KEY",
            "key-a",
            "sha256:" + "2" * 64,
            "KEY_COMPROMISE",
            DecisionCode.SIGNATURE_DENIED,
        ),
        (
            "TRUST_ROOT",
            "root",
            "sha256:" + "0" * 64,
            "ROOT_COMPROMISE",
            DecisionCode.SIGNATURE_DENIED,
        ),
    ],
)
async def test_database_key_and_root_revocation_invalidate_decisions(
    plugin_trust_postgres, case
) -> None:
    subject_type, subject_id, fingerprint, reason, expected = case
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        await registry.publish_view(context)
        service = TrustDecisionService(session, FakeVerifier(), now=lambda: AT)
        before = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )
        assert before.allowed

        revocation = _revocation(EXPECTED_NEXT_SEQUENCE, subject_type)
        revocation.update(
            subject_id=subject_id,
            anchor_fingerprint=fingerprint,
            reason=reason,
        )
        await registry.revoke(revocation)
        await registry.publish_view(context)
        after = await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )
        assert after.code is expected


@pytest.mark.asyncio
async def test_terminal_child_can_record_state_after_root_revocation(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        root = _anchor("root", "sha256:" + "0" * 64)
        key = _anchor("key-a", "sha256:" + "2" * 64, "root")
        await registry.register_anchor(root, _meta("root-active"))
        await registry.register_anchor(key, _meta("key-active"))
        await registry.register_anchor(
            {**root, "state": "REVOKED", "revocation_id": "revocation-root"},
            _meta("root-revoked"),
        )
        await registry.register_anchor(
            {**key, "state": "EXPIRED"},
            _meta("key-expired"),
        )
        latest = (
            await session.execute(
                text(
                    """
                    SELECT state FROM plugin_trust.anchors
                    WHERE anchor_id = 'key-a'
                    ORDER BY record_revision DESC LIMIT 1
                    """
                )
            )
        ).scalar_one()
        assert latest == "EXPIRED"
