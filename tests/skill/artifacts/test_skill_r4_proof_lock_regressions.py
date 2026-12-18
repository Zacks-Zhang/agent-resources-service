"""R4-P1-2：verified proof、dependency closure 与 release 固定 lock 一致。"""

from __future__ import annotations

from dataclasses import replace

import pytest
from _evidence_support import (
    DEFAULT_CONTENT_DIGEST,
    DEFAULT_FIXTURE,
    DEFAULT_NOW,
    DEFAULT_SCOPE,
    make_authority,
    make_evidence,
    make_proof,
    make_records,
    make_release_recovery,
)

from ars.domains.skill import (
    EvidenceKind,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    ReleaseState,
    SkillRelease,
    VerificationProof,
    VerificationRequest,
)


def _target(lock_reference: str) -> EvidenceVerificationTarget:
    return EvidenceVerificationTarget(
        scope=DEFAULT_SCOPE,
        skill_id="skill-1",
        version_id="version-1",
        content_digest=DEFAULT_CONTENT_DIGEST,
        lock_reference=lock_reference,
    )


def _scanning(lock_reference: str) -> SkillRelease:
    return SkillRelease(
        caller=DEFAULT_SCOPE,
        release_id="release-1",
        skill_id="skill-1",
        version_id="version-1",
        lock_reference=lock_reference,
        state=ReleaseState.SCANNING,
        proof=None,
        created_at=DEFAULT_NOW,
        updated_at=DEFAULT_NOW,
    )


def test_valid_proof_cannot_advance_a_release_with_a_different_lock() -> None:
    proof = make_proof(lock_reference="lock-1")
    release = _scanning("lock-2")

    assert not release.can_advance_to(
        ReleaseState.VERIFIED,
        proof=proof,
        verifier=make_authority(),
        content_digest=DEFAULT_CONTENT_DIGEST,
    )
    with pytest.raises(EvidenceVerificationError, match="target release"):
        release.advance(
            ReleaseState.VERIFIED,
            at=DEFAULT_NOW,
            proof=proof,
            verifier=make_authority(),
            content_digest=DEFAULT_CONTENT_DIGEST,
        )


def test_valid_proof_cannot_rehydrate_verified_state_with_a_different_lock() -> None:
    recovery = make_release_recovery(
        ReleaseState.VERIFIED,
        lock_reference="lock-2",
        proof=make_proof(lock_reference="lock-1"),
    )

    with pytest.raises(EvidenceVerificationError, match="target release"):
        SkillRelease.rehydrate(
            recovery,
            verifier=make_authority(),
            content_digest=DEFAULT_CONTENT_DIGEST,
        )


def test_hmac_covers_lock_reference_even_for_a_self_consistent_rebound_proof() -> None:
    proof = make_proof(lock_reference="lock-1")
    rebound_target = replace(proof.target, lock_reference="lock-2")
    rebound = VerificationProof.from_stored(
        proof_id=proof.proof_id,
        target=rebound_target,
        evidence=proof.evidence,
        issued_at=proof.issued_at,
        signature=proof.signature,
    )

    with pytest.raises(EvidenceVerificationError, match="signature is invalid"):
        make_authority().verify(rebound, target=rebound_target)


def test_dependency_closure_evidence_must_belong_to_the_target_lock() -> None:
    records = make_records(fixture=DEFAULT_FIXTURE)
    key = (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1")
    records[key] = replace(records[key], lock_reference="lock-2")

    with pytest.raises(EvidenceVerificationError, match="lock mismatch"):
        make_authority(records).issue(
            VerificationRequest(
                target=_target("lock-1"),
                references=make_evidence(records),
                issued_at=DEFAULT_NOW,
            )
        )


def test_dependency_closure_record_without_lock_is_not_accepted() -> None:
    records = make_records(fixture=DEFAULT_FIXTURE)
    key = (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1")

    with pytest.raises(ValueError, match="requires lock_reference"):
        replace(records[key], lock_reference=None)


def test_same_lock_round_trip_and_durable_proof_reverification_remain_valid() -> None:
    authority = make_authority()
    proof = make_proof(lock_reference="lock-1")
    verified = _scanning("lock-1").advance(
        ReleaseState.VERIFIED,
        at=DEFAULT_NOW,
        proof=proof,
        verifier=authority,
        content_digest=DEFAULT_CONTENT_DIGEST,
    )
    rehydrated = SkillRelease.rehydrate(
        make_release_recovery(ReleaseState.VERIFIED, proof=proof),
        verifier=authority,
        content_digest=DEFAULT_CONTENT_DIGEST,
    )
    first = authority.verify(proof, target=_target("lock-1"))
    second = authority.verify(proof, target=_target("lock-1"))

    assert verified.lock_reference == rehydrated.lock_reference == "lock-1"
    assert first.evidence == second.evidence == proof.evidence
    assert first is not second
