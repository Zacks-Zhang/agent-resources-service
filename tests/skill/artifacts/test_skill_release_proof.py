from __future__ import annotations

import threading
from dataclasses import FrozenInstanceError, fields, replace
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
    make_record,
    make_records,
    make_reference,
    make_target,
)
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import release_evidence as evidence
from ars.domains.skill import release_proof as proof
from ars.domains.skill.artifact_scope import CallerScope
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/release_proof.feature")

_ERROR = "release evidence verification failed"
_SECRET = b"k" * 32
_NOW = datetime(2026, 12, 22, 4, 0, tzinfo=UTC)
_KIND = evidence.EvidenceKind
_SIGNATURE_LENGTH = 64
_CLOSURE_KEY = (_KIND.DEPENDENCY_CLOSURE, "closure-ref")
_Resolver = evidence.EvidenceRecordResolver
_Reference = evidence.EvidenceReference
_Publish = evidence.PublishEvidence
_Target = evidence.EvidenceVerificationTarget
_Record = evidence.EvidenceRecord


def _always_equal(self: object, other: object) -> bool:
    return True


class _EqualStr(str):
    __eq__ = _always_equal
    __hash__ = str.__hash__


class _EqualScope(CallerScope):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = CallerScope.__hash__


class _EqualReference(_Reference):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = _Reference.__hash__


class _EqualPublish(_Publish):
    __slots__ = ()


class _EqualTarget(_Target):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = _Target.__hash__


class _EqualRecord(_Record):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = _Record.__hash__


class _EqualDatetime(datetime):
    pass


def _case() -> tuple[_Target, _Publish, RecordingReader]:
    target = make_target(scope=CallerScope("tenant-a", "caller-a"))
    references = make_publish()
    return target, references, RecordingReader(make_records(target, references))


def _trusted_authority(secret: bytes, reader: Any) -> Any:
    return proof._create_verification_authority(secret, reader)


def _mutate_proof_id(value: Any, stop: threading.Event, original: str, fake: str) -> None:
    while not stop.is_set():
        current = value._proof_id
        object.__setattr__(value, "_proof_id", fake if current == original else original)


def _issued() -> tuple[Any, Any, _Target, RecordingReader]:
    target, references, reader = _case()
    authority = _trusted_authority(_SECRET, reader)
    return authority, authority.issue(_request(target, references)), target, reader


def _request(target: _Target, references: _Publish) -> Any:
    return proof.VerificationRequest(target=target, references=references, issued_at=_NOW)


def _proof_args(issued: Any) -> dict[str, Any]:
    return {
        "proof_id": issued.proof_id,
        "target": issued.target,
        "evidence": issued.evidence,
        "issued_at": issued.issued_at,
        "signature": issued.signature,
    }


def _clone(issued: Any, **changes: Any) -> Any:
    args = _proof_args(issued)
    args.update(changes)
    return proof.VerificationProof.from_stored(**args)


def _record_subclass(record: _Record) -> _EqualRecord:
    return _EqualRecord(*(getattr(record, field.name) for field in fields(record)))


def _changed_target(field: str) -> _Target:
    values = {
        "scope": OTHER,
        "skill_id": "skill-b",
        "version_id": "version-b",
        "content_digest": ALT_DIGEST,
        "lock_reference": "lock:8",
    }
    return make_target(**{field: values[field]})


@given("a complete verified evidence reader", target_fixture="context")
def complete_reader() -> dict[str, Any]:
    target, references, reader = _case()
    return {"t": target, "r": references, "d": reader}


@when("the verification authority issues a proof")
def issue_bdd_proof(context: dict[str, Any]) -> None:
    authority = _trusted_authority(_SECRET, context["d"])
    context["a"] = authority
    context["p"] = authority.issue(_request(context["t"], context["r"]))


@then("the proof verifies from its signed snapshot and yields one capability")
def verify_bdd_proof(context: dict[str, Any]) -> None:
    capability = context["a"].verify(context["p"], target=context["t"])
    snapshot = capability.consume(proof=context["p"], target=context["t"])
    assert type(snapshot) is proof.VerifiedSnapshot
    assert snapshot.proof_id == context["p"].proof_id
    assert snapshot.evidence == context["r"]
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=context["p"], target=context["t"])


@given("malicious evidence subclasses and mutable reader state", target_fixture="context")
def malicious_evidence_context() -> dict[str, Any]:
    target, references, reader = _case()
    malicious = _record_subclass(cast(_Record, reader.records[_CLOSURE_KEY]))
    changed = dict(reader.records)
    changed[_CLOSURE_KEY] = malicious
    return {"t": target, "r": references, "d": reader, "x": changed}


@when("resolution or proof issuance is attempted")
def attempt_malicious_evidence(context: dict[str, Any]) -> None:
    with pytest.raises(TypeError):
        _Resolver(RecordingReader(context["x"])).resolve(
            target=context["t"], references=context["r"]
        )
    with pytest.raises(TypeError):
        _trusted_authority(_SECRET, RecordingReader(context["x"])).issue(
            _request(context["t"], context["r"])
        )


@then("non-exact values are rejected and trusted snapshots stay unchanged")
def malicious_evidence_rejected(context: dict[str, Any]) -> None:
    result = _Resolver(context["d"]).resolve(target=context["t"], references=context["r"])
    expected = context["r"].to_mapping()
    record = cast(_Record, next(iter(context["d"].records.values())))
    object.__setattr__(record, "reference_id", "changed")
    assert type(result) is _Publish and result.to_mapping() == expected


@when("ordinary public authority construction is attempted")
def public_authority_construction(context: dict[str, Any]) -> None:
    with pytest.raises(TypeError):
        proof.VerificationAuthority(_SECRET, context["d"])


@then("public and unregistered authority instances are rejected")
def authority_forgery_rejected(context: dict[str, Any]) -> None:
    forged = object.__new__(proof.VerificationAuthority)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged.issue(_request(context["t"], context["r"]))
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged.verify(object.__new__(proof.VerificationProof), target=context["t"])


@when("a capability is consumed through the public API")
def consume_capability(context: dict[str, Any]) -> None:
    authority = _trusted_authority(_SECRET, context["d"])
    issued = authority.issue(_request(context["t"], context["r"]))
    capability = authority.verify(issued, target=context["t"])
    context.update(
        capability=capability,
        issued=issued,
        snapshot=capability.consume(proof=issued, target=context["t"]),
    )


@then("the returned immutable snapshot carries the authenticated proof and evidence")
def atomic_snapshot(context: dict[str, Any]) -> None:
    snapshot = context["snapshot"]
    assert type(snapshot) is proof.VerifiedSnapshot
    assert snapshot.proof_id == context["issued"].proof_id
    assert snapshot.evidence == context["r"]
    assert snapshot.proof.signature == context["issued"].signature


@then("replaying the capability is rejected")
def capability_replay_rejected(context: dict[str, Any]) -> None:
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        context["capability"].consume(proof=context["issued"], target=context["t"])


def test_public_authority_constructor_is_closed() -> None:
    target, references, reader = _case()
    with pytest.raises(TypeError):
        proof.VerificationAuthority(_SECRET, reader)
    with pytest.raises(TypeError):
        proof.VerificationAuthority.issue(cast(Any, object()), _request(target, references))
    forged = object.__new__(proof.VerificationAuthority)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged.issue(_request(target, references))
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged.verify(object.__new__(proof.VerificationProof), target=target)


def test_capability_consume_returns_atomic_snapshot() -> None:
    authority, issued, target, _ = _issued()
    capability = authority.verify(issued, target=target)
    original_id = issued.proof_id
    snapshot = capability.consume(proof=issued, target=target)
    assert type(snapshot) is proof.VerifiedSnapshot
    assert snapshot.proof_id == original_id
    assert snapshot.target == target
    assert snapshot.evidence == issued.evidence
    assert snapshot.proof.proof_id == original_id
    object.__setattr__(issued, "_proof_id", "proof-" + "f" * 32)
    assert snapshot.proof_id == snapshot.proof.proof_id == original_id
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=issued, target=target)


def test_consume_snapshot_never_mixes_proof_fields_during_mutation() -> None:
    authority, issued, target, _ = _issued()
    original_id = issued.proof_id
    fake_id = "proof-" + "f" * 32
    for _ in range(100):
        capability = authority.verify(issued, target=target)
        stop = threading.Event()
        thread = threading.Thread(
            target=_mutate_proof_id, args=(issued, stop, original_id, fake_id)
        )
        thread.start()
        try:
            try:
                snapshot = capability.consume(proof=issued, target=target)
            except evidence.EvidenceVerificationError:
                continue
            assert snapshot.proof_id == original_id
            assert snapshot.evidence == make_publish()
        finally:
            stop.set()
            thread.join()
            object.__setattr__(issued, "_proof_id", original_id)


def test_exact_types_and_trusted_resolver_snapshots() -> None:
    with pytest.raises(ValueError):
        make_reference(_KIND.SKILL_SCAN, reference_id=_EqualStr("scan-ref"))
    with pytest.raises(TypeError):
        _Publish(scan_report=cast(Any, _EqualReference(_KIND.SKILL_SCAN, "scan-ref", DIGEST)))
    with pytest.raises(TypeError):
        make_target(scope=cast(Any, _EqualScope("tenant-a", "caller-a")))
    with pytest.raises(ValueError):
        make_record(_KIND.SKILL_SCAN, skill_id=_EqualStr("skill-a"))
    with pytest.raises(TypeError):
        make_record(
            _KIND.SKILL_SCAN,
            recorded_at=cast(Any, _EqualDatetime(2026, 12, 22, tzinfo=UTC)),
        )
    bad_target = _EqualTarget(OWNER, "skill-a", "version-a", DIGEST, "lock:7")
    with pytest.raises(TypeError):
        _Resolver(RecordingReader()).resolve(
            target=cast(Any, bad_target), references=make_publish()
        )
    with pytest.raises(TypeError):
        _Resolver(RecordingReader()).resolve(
            target=make_target(), references=cast(Any, _EqualPublish())
        )

    target, references, reader = _case()
    expected = references.to_mapping()

    class MutatingReader(RecordingReader):
        def load(
            self, *, scope: CallerScope, kind: evidence.EvidenceKind, reference_id: str
        ) -> _Record | None:
            object.__setattr__(target, "skill_id", "changed")
            object.__setattr__(target.scope, "caller_id", "changed")
            object.__setattr__(references.scan_report, "digest", ALT_DIGEST)
            return super().load(scope=scope, kind=kind, reference_id=reference_id)

    result = _Resolver(MutatingReader(reader.records)).resolve(target=target, references=references)
    assert result.to_mapping() == expected
    assert type(result) is _Publish
    assert all(
        type(value) is _Reference
        for value in (result.dependency_closure, result.scan_report, result.signature_provenance)
    )
    record = cast(_Record, next(iter(reader.records.values())))
    object.__setattr__(record, "reference_id", "changed")
    object.__setattr__(record.scope, "caller_id", "changed")
    assert result.to_mapping() == expected


def test_authority_issues_durable_immutable_proof_and_one_use_capabilities() -> None:
    target, references, reader = _case()
    for secret in (b"short", bytearray(_SECRET), "k" * 32):
        with pytest.raises((TypeError, ValueError)):
            _trusted_authority(cast(Any, secret), reader)
    authority = _trusted_authority(_SECRET, reader)
    with pytest.raises(AttributeError):
        authority.secret = b"changed"
    with pytest.raises(AttributeError):
        del authority.secret
    with pytest.raises(TypeError):
        authority.issue(cast(Any, object()))
    issued = authority.issue(_request(target, references))
    assert issued.proof_id.startswith("proof-")
    object.__setattr__(issued.target, "skill_id", "changed")
    object.__setattr__(issued.evidence, "scan_report", None)
    object.__setattr__(issued.evidence.signature_provenance, "digest", ALT_DIGEST)
    assert issued.target == target and issued.evidence == make_publish()
    with pytest.raises(AttributeError):
        issued.proof_id = "changed"
    with pytest.raises(AttributeError):
        del issued.signature
    reader.records.clear()
    calls = len(reader.calls)
    capability = authority.verify(issued, target=target)
    snapshot = capability.consume(proof=issued, target=target)
    assert snapshot.evidence == references
    assert snapshot.proof.proof_id == issued.proof_id
    assert len(reader.calls) == calls
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=issued, target=target)

    restored = _clone(issued)
    second = authority.verify(restored, target=target)
    assert second is not capability
    assert second.consume(proof=restored, target=target).evidence == references
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        second.consume(proof=restored, target=target)


def test_tampering_wrong_secret_and_forged_proofs_are_rejected() -> None:
    authority, issued, target, _ = _issued()
    other_signature = ("0" if issued.signature[0] != "0" else "1") + issued.signature[1:]
    candidates = (
        _clone(issued, proof_id="proof-" + "1" * 32),
        _clone(issued, signature=other_signature),
        _clone(issued, issued_at=issued.issued_at + timedelta(seconds=1)),
        _clone(issued, evidence=replace(issued.evidence, scan_report=None)),
    )
    for field in ("scope", "skill_id", "version_id", "content_digest", "lock_reference"):
        with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
            authority.verify(issued, target=_changed_target(field))
        candidates += (_clone(issued, target=_changed_target(field)),)
    for candidate in candidates:
        with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
            authority.verify(candidate, target=target)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        _trusted_authority(b"z" * 32, RecordingReader()).verify(issued, target=target)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(object.__new__(proof.VerificationProof), target=target)
    mutated = _clone(issued)
    object.__setattr__(mutated, "_proof_id", "bad")
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(mutated, target=target)
    object.__setattr__(mutated, "_proof_id", issued.proof_id)
    object.__setattr__(mutated, "_signature", "bad")
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(mutated, target=target)
    with pytest.raises(TypeError):
        proof.VerificationProof()
    with pytest.raises(TypeError):
        authority.verify(cast(Any, object()), target=target)
    with pytest.raises(TypeError):
        authority.verify(issued, target=cast(Any, object()))


def test_capability_rejects_wrong_bindings_tampering_and_forgery() -> None:
    authority, issued, target, _ = _issued()
    restored = _clone(issued)
    authority.verify(restored, target=target)
    capability = authority.verify(issued, target=target)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=restored, target=target)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=issued, target=_changed_target("lock_reference"))
    with pytest.raises(AttributeError):
        capability.proof_id = "changed"
    with pytest.raises(AttributeError):
        del capability.proof_id
    with pytest.raises(TypeError):
        proof.VerifiedEvidence()
    forged = object.__new__(proof.VerifiedEvidence)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        forged.consume(proof=issued, target=target)
    with pytest.raises(TypeError):
        capability.consume(proof=cast(Any, object()), target=target)
    with pytest.raises(TypeError):
        capability.consume(proof=issued, target=cast(Any, object()))

    authority2, issued2, target2, _ = _issued()
    capability2 = authority2.verify(issued2, target=target2)
    object.__setattr__(issued2, "_signature", "0" * _SIGNATURE_LENGTH)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability2.consume(proof=issued2, target=target2)

    class CollidingCapability(proof.VerifiedEvidence):
        __slots__ = ()

        def __hash__(self) -> int:
            return hash(capability)

        def __eq__(self, other: object) -> bool:
            return other is capability

    for _ in range(2):
        forged = object.__new__(CollidingCapability)
        with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
            forged.consume(proof=issued, target=target)


def test_invalid_shapes_requests_and_evidence_fail_closed_without_echo() -> None:
    authority, issued, target, reader = _issued()
    for field, value in (
        ("proof_id", "bad"),
        ("signature", "bad"),
        ("issued_at", datetime(2026, 12, 22)),
        ("target", object()),
        ("evidence", object()),
    ):
        args = _proof_args(issued)
        args[field] = value
        with pytest.raises((TypeError, ValueError)):
            proof.VerificationProof.from_stored(**args)
    for field, value in (
        ("target", object()),
        ("references", object()),
        ("issued_at", datetime(2026, 12, 22)),
    ):
        args = {"target": target, "references": make_publish(), "issued_at": _NOW}
        args[field] = value
        with pytest.raises((TypeError, ValueError)):
            proof.VerificationRequest(**args)
    snapshot_args = {
        "proof_id": issued.proof_id,
        "target": target,
        "evidence": make_publish(),
        "issued_at": _NOW,
        "signature": issued.signature,
    }
    for field, value in (
        ("proof_id", "bad"),
        ("signature", "bad"),
        ("issued_at", datetime(2026, 12, 22)),
        ("target", object()),
        ("evidence", object()),
    ):
        args = snapshot_args | {field: value}
        with pytest.raises((TypeError, ValueError)):
            cast(Any, proof.VerifiedSnapshot)(**args)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.issue(_request(target, make_publish({_KIND.SKILL_SCAN: None})))
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        _trusted_authority(_SECRET, RecordingReader()).issue(_request(target, make_publish()))
    scan = cast(_Record, reader.records[(_KIND.SKILL_SCAN, "scan-ref")])
    invalid_records = (
        replace(scan, verified=False),
        replace(scan, verdict=ScanState.FAILED),
        replace(scan, kind=_KIND.DEPENDENCY_CLOSURE, verdict=None),
    )
    for invalid in invalid_records:
        changed = dict(reader.records)
        changed[(_KIND.SKILL_SCAN, "scan-ref")] = invalid
        with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
            _trusted_authority(_SECRET, RecordingReader(changed)).issue(
                _request(target, make_publish())
            )
    with pytest.raises(evidence.EvidenceVerificationError) as captured:
        _trusted_authority(b"z" * 32, RecordingReader()).verify(issued, target=target)
    assert str(captured.value) == _ERROR
    assert issued.signature not in str(captured.value)
    assert _SECRET.decode() not in str(captured.value)
    with pytest.raises(FrozenInstanceError):
        cast(
            Any, proof.VerificationRequest(target=target, references=make_publish(), issued_at=_NOW)
        ).target = make_target()
