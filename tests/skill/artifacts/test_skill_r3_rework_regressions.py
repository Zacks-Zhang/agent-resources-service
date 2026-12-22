from __future__ import annotations

import gc
import threading
import time
import weakref
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from _evidence_support import (
    ALT_DIGEST,
    DIGEST,
    OTHER,
    OWNER,
    RecordingReader,
    make_publish,
    make_records,
    make_reference,
    make_target,
)

from ars.domains.skill import release_evidence as evidence
from ars.domains.skill import release_models as release
from ars.domains.skill import release_proof as proof

_NOW = datetime(2026, 12, 23, 1, 0, tzinfo=UTC)
_ERROR = "release evidence verification failed"
_KIND = evidence.EvidenceKind
_Target = evidence.EvidenceVerificationTarget
_References = evidence.PublishEvidence


def _secret(marker: int) -> bytes:
    return bytes([marker]) * 32


def _trusted(secret: bytes, reader: RecordingReader) -> proof.VerificationAuthority:
    return proof._create_verification_authority(secret, reader)


def _request(target: _Target, references: _References) -> proof.VerificationRequest:
    return proof.VerificationRequest(target=target, references=references, issued_at=_NOW)


def _identity(target: _Target) -> release.ReleaseIdentity:
    return release.ReleaseIdentity(
        target.scope,
        target.skill_id,
        target.version_id,
        target.content_digest,
        target.lock_reference,
    )


def _scanning(
    lifecycle: release.ReleaseLifecycle, identity: release.ReleaseIdentity
) -> release.ScanningRelease:
    return lifecycle.start(identity).begin_resolving().begin_scanning()


def _case() -> tuple[_Target, _References, RecordingReader]:
    target = make_target()
    references = make_publish()
    return target, references, RecordingReader(make_records(target, references))


def _stored(issued: proof.VerificationProof, **changes: Any) -> proof.VerificationProof:
    fields: dict[str, Any] = {
        "proof_id": issued.proof_id,
        "target": issued.target,
        "evidence": issued.evidence,
        "issued_at": issued.issued_at,
        "signature": issued.signature,
    }
    fields.update(changes)
    return proof.VerificationProof.from_stored(**fields)


def _assert_clean_snapshot(
    snapshot: proof.VerifiedSnapshot,
    issued: proof.VerificationProof,
    target: _Target,
    references: _References,
) -> None:
    assert snapshot.proof_id == issued.proof_id
    assert snapshot.target == target
    assert snapshot.evidence == references
    assert snapshot.target.content_digest == DIGEST
    assert snapshot.evidence.scan_report is not None
    assert snapshot.evidence.scan_report.digest == DIGEST


def _consume_if_clean(
    capability: proof.VerifiedEvidence,
    issued: proof.VerificationProof,
    target: _Target,
    references: _References,
) -> proof.VerifiedSnapshot | None:
    try:
        snapshot = capability.consume(proof=issued, target=target)
    except evidence.EvidenceVerificationError:
        return None
    _assert_clean_snapshot(snapshot, issued, target, references)
    return snapshot


def _assert_rejected(
    authority: proof.VerificationAuthority,
    candidate: proof.VerificationProof,
    target: _Target,
    secret: bytes,
    signature: str,
) -> None:
    with pytest.raises(evidence.EvidenceVerificationError) as captured:
        authority.verify(candidate, target=target)
    assert str(captured.value) == _ERROR
    assert signature not in str(captured.value)
    assert secret.decode() not in str(captured.value)


def test_forged_trust_objects_and_wrong_authorities_fail_before_release() -> None:
    target, references, reader = _case()
    secret = _secret(1)
    authority = _trusted(secret, reader)
    issued = authority.issue(_request(target, references))
    identity = _identity(target)

    with pytest.raises(TypeError):
        proof.VerificationAuthority()
    with pytest.raises(TypeError):
        proof.VerificationProof()
    with pytest.raises(TypeError):
        proof.VerifiedEvidence()

    forged_authority = object.__new__(proof.VerificationAuthority)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged_authority.issue(_request(target, references))
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged_authority.verify(issued, target=target)

    forged_proof = object.__new__(proof.VerificationProof)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(forged_proof, target=target)
    forged_capability = object.__new__(proof.VerifiedEvidence)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged_capability.consume(proof=issued, target=target)

    class ForgedProof(proof.VerificationProof):
        __slots__ = ()

    shaped_forgery = object.__new__(ForgedProof)
    for name in proof.VerificationProof.__slots__:
        object.__setattr__(shaped_forgery, name, getattr(issued, name))
    with pytest.raises(TypeError):
        authority.verify(shaped_forgery, target=target)

    forged_scanning = _scanning(release.ReleaseLifecycle(forged_authority), identity)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged_scanning.verify(proof=issued)
    assert forged_scanning.status is release.ReleaseState.SCANNING

    tampered = (
        _stored(issued, proof_id="proof-" + "1" * 32),
        _stored(issued, signature=f"{int(issued.signature, 16) ^ 1:064x}"),
        _stored(issued, issued_at=issued.issued_at + timedelta(seconds=1)),
    )
    for candidate in tampered:
        _assert_rejected(authority, candidate, target, secret, candidate.signature)

    changed_targets = (
        replace(target, scope=OTHER),
        replace(target, skill_id="skill-b"),
        replace(target, version_id="version-b"),
        replace(target, content_digest=ALT_DIGEST),
        replace(target, lock_reference="lock:8"),
    )
    for changed_target in changed_targets:
        _assert_rejected(authority, issued, changed_target, secret, issued.signature)
        rebound = _stored(issued, target=changed_target)
        _assert_rejected(authority, rebound, changed_target, secret, rebound.signature)

    dependency = references.dependency_closure
    scan_report = references.scan_report
    signature_provenance = references.signature_provenance
    assert dependency is not None
    assert scan_report is not None
    assert signature_provenance is not None
    changed_evidence = (
        replace(references, dependency_closure=None),
        replace(references, scan_report=None),
        replace(references, signature_provenance=None),
        replace(references, dependency_closure=replace(dependency, reference_id="closure-changed")),
        replace(references, scan_report=replace(scan_report, reference_id="scan-changed")),
        replace(
            references,
            signature_provenance=replace(signature_provenance, reference_id="sig-changed"),
        ),
        replace(references, dependency_closure=replace(dependency, digest=ALT_DIGEST)),
        replace(references, scan_report=replace(scan_report, digest=ALT_DIGEST)),
        replace(references, signature_provenance=replace(signature_provenance, digest=ALT_DIGEST)),
    )
    for evidence_changes in changed_evidence:
        rebound = _stored(issued, evidence=evidence_changes)
        _assert_rejected(authority, rebound, target, secret, rebound.signature)

    foreign = _trusted(_secret(2), reader)
    _assert_rejected(foreign, issued, target, _secret(2), issued.signature)


def test_capability_is_one_use_and_bound_to_exact_proof_and_target() -> None:
    target, references, reader = _case()
    authority = _trusted(_secret(3), reader)
    first = authority.issue(_request(target, references))
    second = authority.issue(_request(target, references))
    capability = authority.verify(first, target=target)

    other_target = make_target(lock_reference="lock:8")
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=first, target=other_target)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=second, target=target)

    snapshot = capability.consume(proof=first, target=target)
    assert snapshot.proof_id == first.proof_id
    assert snapshot.target == target
    assert snapshot.evidence == references
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=first, target=target)

    object.__setattr__(first._target, "lock_reference", "lock:8")
    object.__setattr__(first._evidence.scan_report, "digest", ALT_DIGEST)
    assert snapshot.target == target
    assert snapshot.evidence == references
    assert snapshot.proof.target == target
    with pytest.raises(FrozenInstanceError):
        cast(Any, snapshot).proof_id = "proof-" + "2" * 32
    with pytest.raises(FrozenInstanceError):
        cast(Any, snapshot.target).lock_reference = "lock:8"

    tampered = authority.issue(_request(target, references))
    lost_capability = authority.verify(tampered, target=target)
    object.__setattr__(tampered._target, "lock_reference", "lock:8")
    object.__setattr__(tampered._evidence.scan_report, "digest", ALT_DIGEST)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        lost_capability.consume(proof=tampered, target=target)


def test_consumer_never_returns_mixed_target_and_evidence_during_tampering() -> None:
    target, references, reader = _case()
    authority = _trusted(_secret(4), reader)
    issued = authority.issue(_request(target, references))
    capabilities = [authority.verify(issued, target=target) for _ in range(128)]
    original_target = issued._target
    original_evidence = issued._evidence
    alternate_target = make_target(content_digest=ALT_DIGEST, lock_reference="lock:8")
    alternate_evidence = make_publish(
        {_KIND.SKILL_SCAN: make_reference(_KIND.SKILL_SCAN, digest=ALT_DIGEST)}
    )
    started = threading.Event()
    stop = threading.Event()

    def mutate_during_consumption() -> None:
        while not stop.is_set():
            object.__setattr__(issued, "_target", alternate_target)
            object.__setattr__(issued, "_evidence", alternate_evidence)
            object.__setattr__(issued, "_target", original_target)
            object.__setattr__(issued, "_evidence", original_evidence)
            started.set()

    thread = threading.Thread(target=mutate_during_consumption)
    thread.start()
    try:
        assert started.wait(timeout=5)
        for capability in capabilities:
            _consume_if_clean(capability, issued, target, references)
            time.sleep(0)
    finally:
        stop.set()
        thread.join()
        object.__setattr__(issued, "_target", original_target)
        object.__setattr__(issued, "_evidence", original_evidence)

    rejected_capability = authority.verify(issued, target=target)
    object.__setattr__(issued, "_target", alternate_target)
    object.__setattr__(issued, "_evidence", alternate_evidence)
    assert _consume_if_clean(rejected_capability, issued, target, references) is None
    object.__setattr__(issued, "_target", original_target)
    object.__setattr__(issued, "_evidence", original_evidence)

    clean_capability = authority.verify(issued, target=target)
    assert _consume_if_clean(clean_capability, issued, target, references) is not None


def test_same_secret_authorities_share_retirement_across_gc_and_rebuild() -> None:
    target, references, reader = _case()
    identity = _identity(target)
    secret = _secret(5)
    authority = _trusted(secret, reader)
    lifecycle = release.ReleaseLifecycle(authority)
    first = authority.issue(_request(target, references))
    stale_verified = _scanning(lifecycle, identity).verify(proof=first)

    second = authority.issue(_request(target, references))
    second_scanning = _scanning(lifecycle, identity)
    published = second_scanning.verify(proof=second).publish()
    rollback = published.rollback()
    with pytest.raises(release.ReleaseStateError):
        stale_verified.publish()

    peer = _trusted(secret, reader)
    peer_lifecycle = release.ReleaseLifecycle(peer)
    peer_scanning = _scanning(peer_lifecycle, identity)
    for retired in (first, second):
        with pytest.raises(release.ReleaseStateError):
            peer_scanning.verify(proof=retired)

    authority_ref = weakref.ref(authority)
    peer_ref = weakref.ref(peer)
    del (
        authority,
        lifecycle,
        second_scanning,
        stale_verified,
        published,
        rollback,
        peer,
        peer_lifecycle,
        peer_scanning,
    )
    gc.collect()
    assert authority_ref() is None
    assert peer_ref() is None

    rebuilt = _trusted(secret, reader)
    rebuilt_scanning = _scanning(release.ReleaseLifecycle(rebuilt), identity)
    for retired in (first, second):
        with pytest.raises(release.ReleaseStateError):
            rebuilt_scanning.verify(proof=retired)
        assert rebuilt_scanning.status is release.ReleaseState.SCANNING

    fresh = rebuilt.issue(_request(target, references))
    verified = rebuilt_scanning.verify(proof=fresh)
    assert verified.publish().proof_id == fresh.proof_id

    foreign = _trusted(_secret(6), reader)
    for retired in (first, second):
        _assert_rejected(foreign, retired, target, _secret(6), retired.signature)


def test_release_stage_exposes_only_immutable_defensive_snapshots() -> None:
    target, references, reader = _case()
    authority = _trusted(_secret(7), reader)
    issued = authority.issue(_request(target, references))
    scanning = _scanning(release.ReleaseLifecycle(authority), _identity(target))
    verified = scanning.verify(proof=issued)

    exposed = verified.snapshot
    object.__setattr__(exposed, "proof_id", "proof-" + "3" * 32)
    object.__setattr__(exposed.target, "lock_reference", "lock:8")
    object.__setattr__(exposed.evidence.scan_report, "digest", ALT_DIGEST)
    assert verified.target == target
    assert verified.proof_id == issued.proof_id
    assert verified.evidence == references
    assert verified.snapshot.proof_id == issued.proof_id
    assert verified.snapshot.target == target
    assert verified.snapshot.evidence == references

    with pytest.raises(AttributeError):
        cast(Any, verified).status = release.ReleaseState.DRAFT
    with pytest.raises(TypeError):
        release.PublishedRelease()
    forged_published = object.__new__(release.PublishedRelease)
    with pytest.raises(release.ReleaseStateError):
        forged_published.rollback()

    published = verified.publish()
    assert published.proof_id == issued.proof_id
    assert published.identity.scope == OWNER
    assert published.target == target
    assert published.evidence == references
