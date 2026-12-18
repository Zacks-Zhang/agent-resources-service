"""R2-F2 服务端 proof、真实记录绑定与 transition 门禁回归。"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

import pytest

from ars.domains.skill import (
    CallerScope,
    EvidenceKind,
    EvidenceRecord,
    EvidenceReference,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    PublishEvidence,
    ReleaseState,
    ScanVerdict,
    SkillRelease,
    VerificationAuthority,
    VerificationProof,
    VerificationRequest,
    file_digest,
)

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
OTHER_SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-b")
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
SECRET = b"r2-verification-secret-at-least-32-bytes"


def _digest(kind: EvidenceKind, reference_id: str) -> str:
    return file_digest(f"{kind.value}:{reference_id}".encode())


class _Reader:
    def __init__(self, records: dict[tuple[str, str], EvidenceRecord] | None = None) -> None:
        self.records = records or {}

    def load(
        self, *, scope: CallerScope, kind: EvidenceKind, reference_id: str
    ) -> EvidenceRecord | None:
        return self.records.get((kind.value, reference_id))


def _record(
    kind: EvidenceKind,
    reference_id: str,
    **changes: object,
) -> EvidenceRecord:
    base: dict[str, Any] = {
        "kind": kind,
        "scope": SCOPE,
        "skill_id": "skill-1",
        "version_id": "version-1",
        "content_digest": DIGEST,
        "reference_id": reference_id,
        "digest": _digest(kind, reference_id),
        "recorded_at": NOW,
        "lock_reference": ("lock-1" if kind is EvidenceKind.DEPENDENCY_CLOSURE else None),
        "verdict": None,
        "verified": True,
    }
    base.update(changes)
    return EvidenceRecord(**base)


def _records() -> dict[tuple[str, str], EvidenceRecord]:
    return {
        (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1"): _record(
            EvidenceKind.DEPENDENCY_CLOSURE, "closure-1"
        ),
        (EvidenceKind.SKILL_SCAN.value, "scan-1"): _record(
            EvidenceKind.SKILL_SCAN, "scan-1", verdict=ScanVerdict.PASSED
        ),
        (EvidenceKind.SIGNATURE_PROVENANCE.value, "signature-1"): _record(
            EvidenceKind.SIGNATURE_PROVENANCE, "signature-1"
        ),
    }


def _references(records: dict[tuple[str, str], EvidenceRecord] | None = None) -> PublishEvidence:
    records = records or _records()
    return PublishEvidence(
        dependency_closure=EvidenceReference(
            kind=EvidenceKind.DEPENDENCY_CLOSURE,
            reference_id="closure-1",
            digest=records[(EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1")].digest,
        ),
        scan_report=EvidenceReference(
            kind=EvidenceKind.SKILL_SCAN,
            reference_id="scan-1",
            digest=records[(EvidenceKind.SKILL_SCAN.value, "scan-1")].digest,
        ),
        signature_provenance=EvidenceReference(
            kind=EvidenceKind.SIGNATURE_PROVENANCE,
            reference_id="signature-1",
            digest=records[(EvidenceKind.SIGNATURE_PROVENANCE.value, "signature-1")].digest,
        ),
    )


def _authority(
    records: dict[tuple[str, str], EvidenceRecord] | None = None,
) -> VerificationAuthority:
    return VerificationAuthority(secret=SECRET, reader=_Reader(records or _records()))


def _target(
    content_digest: str = DIGEST, lock_reference: str = "lock-1"
) -> EvidenceVerificationTarget:
    return EvidenceVerificationTarget(
        scope=SCOPE,
        skill_id="skill-1",
        version_id="version-1",
        content_digest=content_digest,
        lock_reference=lock_reference,
    )


def _request(
    records: dict[tuple[str, str], EvidenceRecord] | None = None,
    references: PublishEvidence | None = None,
) -> VerificationRequest:
    return VerificationRequest(
        target=_target(),
        references=references or _references(records),
        issued_at=NOW,
    )


def _proof(records: dict[tuple[str, str], EvidenceRecord] | None = None) -> VerificationProof:
    records = records or _records()
    return _authority(records).issue(_request(records))


def _release(state: ReleaseState = ReleaseState.SCANNING, **changes: object) -> SkillRelease:
    base: dict[str, Any] = {
        "caller": SCOPE,
        "release_id": "release-1",
        "skill_id": "skill-1",
        "version_id": "version-1",
        "lock_reference": "lock-1",
        "state": state,
        "proof": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    base.update(changes)
    return SkillRelease(**base)


def test_verification_proof_cannot_be_constructed_by_a_client() -> None:
    with pytest.raises(TypeError, match="VerificationAuthority"):
        VerificationProof()


def test_evidence_record_rejects_invalid_verdict_and_verified_shapes() -> None:
    with pytest.raises(ValueError, match="requires a verdict"):
        _record(EvidenceKind.SKILL_SCAN, "scan-1")
    with pytest.raises(ValueError, match="only scan evidence"):
        _record(
            EvidenceKind.DEPENDENCY_CLOSURE,
            "closure-1",
            verdict=ScanVerdict.PASSED,
        )
    with pytest.raises(TypeError):
        _record(EvidenceKind.DEPENDENCY_CLOSURE, "closure-1", verified=cast(Any, "yes"))


def test_authority_rejects_short_secret_and_incomplete_references() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        VerificationAuthority(secret=b"short", reader=_Reader())

    with pytest.raises(EvidenceVerificationError, match="all three"):
        _authority().issue(_request(_records(), PublishEvidence()))


def test_tampered_proof_signature_is_rejected() -> None:
    proof = _proof()
    object.__setattr__(proof, "_signature", "0" * 64)

    with pytest.raises(EvidenceVerificationError, match="signature"):
        _authority().verify(proof, target=_target())


def test_verifier_issues_proof_only_from_matching_real_records() -> None:
    proof = _proof()
    authority = _authority()

    assert proof.proof_id.startswith("proof-")
    assert proof.scope is SCOPE
    assert proof.skill_id == "skill-1"
    assert proof.version_id == "version-1"
    assert proof.content_digest == DIGEST
    assert proof.evidence.complete is True
    capability = authority.verify(proof, target=_target())
    assert capability.evidence == proof.evidence


def test_verified_transition_accepts_server_proof_and_rejects_raw_evidence() -> None:
    authority = _authority()
    proof = _proof()
    release = _release()

    verified = release.advance(
        ReleaseState.VERIFIED,
        at=NOW,
        proof=proof,
        verifier=authority,
        content_digest=DIGEST,
    )

    assert verified.state is ReleaseState.VERIFIED
    assert verified.evidence == proof.evidence
    with pytest.raises(ValueError):
        release.advance(ReleaseState.VERIFIED, at=NOW)
    with pytest.raises(EvidenceVerificationError):
        release.advance(
            ReleaseState.VERIFIED,
            at=NOW,
            proof=cast(Any, proof.evidence),
            verifier=authority,
            content_digest=DIGEST,
        )
    with pytest.raises(EvidenceVerificationError):
        release.advance(
            ReleaseState.VERIFIED,
            at=NOW,
            proof=proof,
            verifier=authority,
            content_digest=OTHER_DIGEST,
        )


@pytest.mark.parametrize(
    "records,references",
    [
        (
            {
                **_records(),
                (EvidenceKind.SKILL_SCAN.value, "scan-1"): _record(
                    EvidenceKind.SKILL_SCAN,
                    "scan-1",
                    version_id="version-2",
                    verdict=ScanVerdict.PASSED,
                ),
            },
            None,
        ),
        (
            {
                **_records(),
                (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1"): _record(
                    EvidenceKind.SIGNATURE_PROVENANCE, "closure-1"
                ),
            },
            None,
        ),
        (
            {
                **_records(),
                (EvidenceKind.SKILL_SCAN.value, "scan-1"): _record(
                    EvidenceKind.SKILL_SCAN, "scan-1", verdict=ScanVerdict.FAILED
                ),
            },
            None,
        ),
        (
            {
                **_records(),
                (EvidenceKind.SKILL_SCAN.value, "scan-1"): _record(
                    EvidenceKind.SKILL_SCAN,
                    "scan-1",
                    content_digest=OTHER_DIGEST,
                    verdict=ScanVerdict.PASSED,
                ),
            },
            None,
        ),
        (
            _records(),
            PublishEvidence(
                dependency_closure=_references().dependency_closure,
                scan_report=EvidenceReference(
                    kind=EvidenceKind.SKILL_SCAN,
                    reference_id="scan-1",
                    digest=file_digest(b"wrong-record-digest"),
                ),
                signature_provenance=_references().signature_provenance,
            ),
        ),
        (
            {
                **_records(),
                (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1"): _record(
                    EvidenceKind.DEPENDENCY_CLOSURE, "closure-1", verified=False
                ),
            },
            None,
        ),
    ],
)
def test_verifier_rejects_other_version_failed_scan_wrong_digest_and_unverified_records(
    records: dict[tuple[str, str], EvidenceRecord], references: PublishEvidence | None
) -> None:
    authority = _authority(records)
    refs = references or _references(records)

    with pytest.raises(EvidenceVerificationError):
        authority.issue(_request(records, refs))


def test_verifier_rejects_missing_record_and_other_caller_record() -> None:
    authority = VerificationAuthority(secret=SECRET, reader=_Reader(_records()))
    missing = PublishEvidence(
        dependency_closure=EvidenceReference(
            kind=EvidenceKind.DEPENDENCY_CLOSURE,
            reference_id="missing",
            digest=file_digest(b"missing"),
        ),
        scan_report=_references().scan_report,
        signature_provenance=_references().signature_provenance,
    )
    with pytest.raises(EvidenceVerificationError, match="does not exist"):
        authority.issue(_request(_records(), missing))

    other_records = {
        **_records(),
        (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1"): _record(
            EvidenceKind.DEPENDENCY_CLOSURE, "closure-1", scope=OTHER_SCOPE
        ),
    }
    with pytest.raises(EvidenceVerificationError, match="caller"):
        _authority(other_records).issue(_request(other_records))


def test_proof_cannot_be_reused_for_another_release() -> None:
    proof = _proof()
    other_release = _release(skill_id="skill-2")

    with pytest.raises(EvidenceVerificationError, match="does not match"):
        other_release.advance(
            ReleaseState.VERIFIED,
            at=NOW,
            proof=proof,
            verifier=_authority(),
            content_digest=DIGEST,
        )
