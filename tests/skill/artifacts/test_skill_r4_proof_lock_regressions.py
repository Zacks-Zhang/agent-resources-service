from __future__ import annotations

import gc
import weakref
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from _evidence_support import (
    RecordingReader,
    make_publish,
    make_record,
    make_records,
    make_target,
)

from ars.domains.skill import release_evidence as evidence
from ars.domains.skill import release_models as release
from ars.domains.skill import release_proof as proof

_SECRET = b"r4-proof-lock-secret-" + b"k" * 24
_NOW = datetime(2026, 12, 23, 6, 0, tzinfo=UTC)
_ERROR = "release evidence verification failed"
_KINDS = tuple(evidence.EvidenceKind)
_FIELD_BY_KIND = {
    evidence.EvidenceKind.DEPENDENCY_CLOSURE: "dependency_closure",
    evidence.EvidenceKind.SKILL_SCAN: "scan_report",
    evidence.EvidenceKind.SIGNATURE_PROVENANCE: "signature_provenance",
}


def _trusted(secret: bytes, reader: RecordingReader) -> proof.VerificationAuthority:
    return proof._create_verification_authority(secret, reader)


def _request(
    target: evidence.EvidenceVerificationTarget,
    references: evidence.PublishEvidence,
) -> proof.VerificationRequest:
    return proof.VerificationRequest(target=target, references=references, issued_at=_NOW)


def _identity(target: evidence.EvidenceVerificationTarget) -> release.ReleaseIdentity:
    return release.ReleaseIdentity(
        target.scope,
        target.skill_id,
        target.version_id,
        target.content_digest,
        target.lock_reference,
    )


def _scanning(
    lifecycle: release.ReleaseLifecycle,
    identity: release.ReleaseIdentity,
) -> release.ScanningRelease:
    return lifecycle.start(identity).begin_resolving().begin_scanning()


def _rehydrate(value: proof.VerificationProof) -> proof.VerificationProof:
    return proof.VerificationProof.from_stored(
        proof_id=value.proof_id,
        target=value.target,
        evidence=value.evidence,
        issued_at=value.issued_at,
        signature=value.signature,
    )


def test_cross_lock_proof_rebind_cannot_verify_or_publish_even_with_same_secret() -> None:
    target_a = make_target(lock_reference="lock:a")
    target_b = make_target(lock_reference="lock:b")
    references = make_publish()
    reader_a = RecordingReader(make_records(target_a, references))
    reader_b = RecordingReader(make_records(target_b, references))
    authority_a = _trusted(_SECRET, reader_a)
    authority_b = _trusted(_SECRET, reader_b)
    issued_a = authority_a.issue(_request(target_a, references))

    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR) as wrong_target:
        authority_b.verify(issued_a, target=target_b)
    assert _SECRET.decode() not in str(wrong_target.value)
    assert issued_a.signature not in str(wrong_target.value)

    rebound = proof.VerificationProof.from_stored(
        proof_id=issued_a.proof_id,
        target=target_b,
        evidence=issued_a.evidence,
        issued_at=issued_a.issued_at,
        signature=issued_a.signature,
    )
    assert rebound.target == target_b
    assert rebound.target.lock_reference == "lock:b"
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority_b.verify(rebound, target=target_b)

    capability = authority_a.verify(issued_a, target=target_a)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=rebound, target=target_b)

    lock_b_lifecycle = release.ReleaseLifecycle(authority_b)
    scanning_b = _scanning(lock_b_lifecycle, _identity(target_b))
    for candidate in (issued_a, rebound):
        with pytest.raises(evidence.EvidenceVerificationError):
            scanning_b.verify(proof=candidate)
        assert scanning_b.status is release.ReleaseState.SCANNING

    fresh_b = authority_b.issue(_request(target_b, references))
    published_b = scanning_b.verify(proof=fresh_b).publish()
    published_a = (
        _scanning(release.ReleaseLifecycle(authority_a), _identity(target_a))
        .verify(proof=issued_a)
        .publish()
    )
    assert published_a.target == target_a
    assert published_b.target == target_b
    assert published_a.proof_id == issued_a.proof_id
    assert published_b.proof_id == fresh_b.proof_id
    assert published_a.proof_id != published_b.proof_id


@pytest.mark.parametrize("kind", _KINDS, ids=lambda kind: kind.value)
@pytest.mark.parametrize("defect", ("missing", "wrong_lock"))
def test_each_evidence_record_must_bind_the_exact_target_lock(
    kind: evidence.EvidenceKind, defect: str
) -> None:
    target = make_target(lock_reference="lock:a")
    references = make_publish()
    records = make_records(target, references)
    reference = getattr(references, _FIELD_BY_KIND[kind])
    assert reference is not None
    key = (kind, reference.reference_id)

    if defect == "missing":
        with pytest.raises(ValueError):
            make_record(kind, lock_reference=None)  # type: ignore[arg-type]
        invalid = replace(records[key])
        object.__setattr__(invalid, "lock_reference", None)
        expected_error: type[Exception] = ValueError
        expected_message = "lock_reference must be an exact string"
    else:
        invalid = make_record(kind, lock_reference="lock:b")
        expected_error = evidence.EvidenceVerificationError
        expected_message = _ERROR
    records[key] = invalid

    reader = RecordingReader(records)
    with pytest.raises(expected_error, match=expected_message) as resolved:
        evidence.EvidenceRecordResolver(reader).resolve(target=target, references=references)
    assert _SECRET.decode() not in str(resolved.value)

    with pytest.raises(expected_error, match=expected_message) as issued:
        _trusted(_SECRET, reader).issue(_request(target, references))
    assert _SECRET.decode() not in str(issued.value)


def test_same_lock_durable_proof_survives_rehydrate_and_is_retired_by_rollback() -> None:
    target = make_target(lock_reference="lock:durable")
    references = make_publish()
    reader = RecordingReader(make_records(target, references))
    original = _trusted(_SECRET, reader)
    issued = original.issue(_request(target, references))
    rehydrated = _rehydrate(issued)
    assert rehydrated is not issued
    assert rehydrated.proof_id == issued.proof_id
    assert rehydrated.target.lock_reference == target.lock_reference

    original_ref = weakref.ref(original)
    del original
    gc.collect()
    assert original_ref() is None

    rebuilt = _trusted(_SECRET, reader)
    capability = rebuilt.verify(rehydrated, target=target)
    snapshot = capability.consume(proof=rehydrated, target=target)
    assert snapshot.target == target
    assert snapshot.evidence == references
    assert snapshot.proof.proof_id == issued.proof_id
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=rehydrated, target=target)

    lifecycle = release.ReleaseLifecycle(rebuilt)
    identity = _identity(target)
    published = _scanning(lifecycle, identity).verify(proof=rehydrated).publish()
    deprecated = published.deprecate()
    assert published.status is release.ReleaseState.PUBLISHED
    assert deprecated.status is release.ReleaseState.DEPRECATED
    assert deprecated.snapshot.target == target
    assert deprecated.snapshot.evidence == references
    assert deprecated.proof_id == issued.proof_id

    rollback = deprecated.rollback()
    assert rollback.status is release.ReleaseState.DRAFT
    rescanned = _scanning(lifecycle, identity)
    with pytest.raises(release.ReleaseStateError):
        rescanned.verify(proof=rehydrated)
    assert rescanned.status is release.ReleaseState.SCANNING

    fresh = rebuilt.issue(_request(target, references))
    assert fresh.proof_id != issued.proof_id
    replaced = rescanned.verify(proof=fresh).publish()
    assert replaced.status is release.ReleaseState.PUBLISHED
    assert replaced.target == target
    assert replaced.proof_id == fresh.proof_id
