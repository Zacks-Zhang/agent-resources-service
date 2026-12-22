from __future__ import annotations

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

from ars.domains.skill import release_evidence as evidence
from ars.domains.skill.artifact_scope import CallerScope
from ars.domains.skill.scan_types import ScanState

try:
    from ars.domains.skill import release_proof as proof
except ImportError:
    proof = None  # type: ignore[assignment]

_ERROR = "release evidence verification failed"
_SECRET = b"k" * 32
_NOW = datetime(2026, 12, 22, 4, 0, tzinfo=UTC)
_KIND = evidence.EvidenceKind
_SIGNATURE_LENGTH = 64


def _always_equal(self: object, other: object) -> bool:
    return True


class _EqualStr(str):
    __eq__ = _always_equal
    __hash__ = str.__hash__


class _EqualScope(CallerScope):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = CallerScope.__hash__


class _EqualReference(evidence.EvidenceReference):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = evidence.EvidenceReference.__hash__


class _EqualPublish(evidence.PublishEvidence):
    __slots__ = ()


class _EqualTarget(evidence.EvidenceVerificationTarget):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = evidence.EvidenceVerificationTarget.__hash__


class _EqualRecord(evidence.EvidenceRecord):
    __slots__ = ("state",)
    __eq__ = _always_equal
    __hash__ = evidence.EvidenceRecord.__hash__


class _EqualDatetime(datetime):
    pass


def _module() -> Any:
    assert proof is not None, "release_proof module is missing"
    return proof


def _case() -> tuple[
    evidence.EvidenceVerificationTarget, evidence.PublishEvidence, RecordingReader
]:
    target = make_target(scope=CallerScope("tenant-a", "caller-a"))
    references = make_publish()
    return target, references, RecordingReader(make_records(target, references))


def _issued() -> tuple[Any, Any, evidence.EvidenceVerificationTarget, RecordingReader]:
    module = _module()
    target, references, reader = _case()
    authority = module.VerificationAuthority(_SECRET, reader)
    return (
        authority,
        authority.issue(
            module.VerificationRequest(target=target, references=references, issued_at=_NOW)
        ),
        target,
        reader,
    )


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
    return _module().VerificationProof.from_stored(**args)


def _record_subclass(record: evidence.EvidenceRecord) -> _EqualRecord:
    return _EqualRecord(*(getattr(record, field.name) for field in fields(record)))


def _changed_target(field: str) -> evidence.EvidenceVerificationTarget:
    values: dict[str, Any] = {
        "scope": OTHER,
        "skill_id": "skill-b",
        "version_id": "version-b",
        "content_digest": ALT_DIGEST,
        "lock_reference": "lock:8",
    }
    return make_target(**{field: values[field]})


def test_exact_types_and_trusted_resolver_snapshots() -> None:
    with pytest.raises(ValueError):
        make_reference(_KIND.SKILL_SCAN, reference_id=_EqualStr("scan-ref"))
    with pytest.raises(TypeError):
        evidence.PublishEvidence(
            scan_report=cast(Any, _EqualReference(_KIND.SKILL_SCAN, "scan-ref", DIGEST))
        )
    with pytest.raises(TypeError):
        make_target(scope=cast(Any, _EqualScope("tenant-a", "caller-a")))
    with pytest.raises(ValueError):
        make_record(_KIND.SKILL_SCAN, skill_id=_EqualStr("skill-a"))
    with pytest.raises(TypeError):
        make_record(
            _KIND.SKILL_SCAN,
            recorded_at=cast(Any, _EqualDatetime(2026, 12, 22, tzinfo=UTC)),
        )
    with pytest.raises(TypeError):
        evidence.EvidenceRecordResolver(RecordingReader()).resolve(
            target=cast(Any, _EqualTarget(OWNER, "skill-a", "version-a", DIGEST, "lock:7")),
            references=make_publish(),
        )
    with pytest.raises(TypeError):
        evidence.EvidenceRecordResolver(RecordingReader()).resolve(
            target=make_target(), references=cast(Any, _EqualPublish())
        )

    target, references, reader = _case()
    expected = references.to_mapping()

    class MutatingReader(RecordingReader):
        def load(
            self, *, scope: CallerScope, kind: evidence.EvidenceKind, reference_id: str
        ) -> evidence.EvidenceRecord | None:
            object.__setattr__(target, "skill_id", "changed")
            object.__setattr__(target.scope, "caller_id", "changed")
            object.__setattr__(references.scan_report, "digest", ALT_DIGEST)
            return super().load(scope=scope, kind=kind, reference_id=reference_id)

    result = evidence.EvidenceRecordResolver(MutatingReader(reader.records)).resolve(
        target=target, references=references
    )
    assert result.to_mapping() == expected
    assert type(result) is evidence.PublishEvidence
    assert all(
        type(value) is evidence.EvidenceReference
        for value in (result.dependency_closure, result.scan_report, result.signature_provenance)
    )
    record = cast(evidence.EvidenceRecord, next(iter(reader.records.values())))
    object.__setattr__(record, "reference_id", "changed")
    object.__setattr__(record.scope, "caller_id", "changed")
    assert result.to_mapping() == expected


def test_reader_record_subclasses_are_rejected_by_resolver_and_issuer() -> None:
    module = _module()
    target, references, reader = _case()
    key = (_KIND.DEPENDENCY_CLOSURE, "closure-ref")
    malicious = _record_subclass(cast(evidence.EvidenceRecord, reader.records[key]))
    object.__setattr__(malicious, "state", "misleading equality state")
    changed = dict(reader.records)
    changed[key] = malicious
    with pytest.raises(TypeError, match="EvidenceRecord"):
        evidence.EvidenceRecordResolver(RecordingReader(cast(Any, changed))).resolve(
            target=target, references=references
        )
    request = module.VerificationRequest(target=target, references=references, issued_at=_NOW)
    with pytest.raises(TypeError, match="EvidenceRecord"):
        module.VerificationAuthority(_SECRET, RecordingReader(cast(Any, changed))).issue(request)


def test_authority_issues_durable_immutable_proof_and_one_use_capabilities() -> None:
    module = _module()
    target, references, reader = _case()
    for secret in (b"short", bytearray(_SECRET), "k" * 32):
        with pytest.raises((TypeError, ValueError)):
            module.VerificationAuthority(cast(Any, secret), reader)
    authority = module.VerificationAuthority(_SECRET, reader)
    with pytest.raises(TypeError):
        authority.issue(cast(Any, object()))
    issued = authority.issue(
        module.VerificationRequest(target=target, references=references, issued_at=_NOW)
    )
    assert issued.proof_id.startswith("proof-")
    assert issued.target == target and issued.evidence == references and issued.issued_at == _NOW
    with pytest.raises(AttributeError):
        issued.proof_id = "changed"
    with pytest.raises(AttributeError):
        del issued.signature
    reader.records.clear()
    calls = len(reader.calls)
    capability = authority.verify(issued, target=target)
    assert capability.proof_id == issued.proof_id and capability.target == target
    assert capability.consume(proof=issued, target=target) == references
    assert len(reader.calls) == calls
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        capability.consume(proof=issued, target=target)

    restored = _clone(issued)
    second = authority.verify(restored, target=target)
    assert second is not capability
    assert second.consume(proof=restored, target=target) == references
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        second.consume(proof=restored, target=target)


def test_tampering_wrong_secret_and_forged_proofs_are_rejected() -> None:
    module = _module()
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
        module.VerificationAuthority(b"z" * 32, RecordingReader()).verify(issued, target=target)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(object.__new__(module.VerificationProof), target=target)
    mutated = _clone(issued)
    object.__setattr__(mutated, "_proof_id", "bad")
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(mutated, target=target)
    object.__setattr__(mutated, "_proof_id", issued.proof_id)
    object.__setattr__(mutated, "_signature", "bad")
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.verify(mutated, target=target)
    with pytest.raises(TypeError):
        module.VerificationProof()
    with pytest.raises(TypeError):
        authority.verify(cast(Any, object()), target=target)
    with pytest.raises(TypeError):
        authority.verify(issued, target=cast(Any, object()))


def test_capability_rejects_wrong_bindings_tampering_and_forgery() -> None:
    module = _module()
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
        module.VerifiedEvidence()
    forged = object.__new__(module.VerifiedEvidence)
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


def test_invalid_shapes_requests_and_evidence_fail_closed_without_echo() -> None:
    module = _module()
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
            module.VerificationProof.from_stored(**args)
    for field, value in (
        ("target", object()),
        ("references", object()),
        ("issued_at", datetime(2026, 12, 22)),
    ):
        args = {"target": target, "references": make_publish(), "issued_at": _NOW}
        args[field] = value
        with pytest.raises((TypeError, ValueError)):
            module.VerificationRequest(**args)
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        authority.issue(
            module.VerificationRequest(
                target=target, references=make_publish({_KIND.SKILL_SCAN: None}), issued_at=_NOW
            )
        )
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        module.VerificationAuthority(_SECRET, RecordingReader()).issue(
            module.VerificationRequest(target=target, references=make_publish(), issued_at=_NOW)
        )
    scan = cast(evidence.EvidenceRecord, reader.records[(_KIND.SKILL_SCAN, "scan-ref")])
    invalid_records = (
        replace(scan, verified=False),
        replace(scan, verdict=ScanState.FAILED),
        replace(scan, kind=_KIND.DEPENDENCY_CLOSURE, verdict=None),
    )
    for invalid in invalid_records:
        changed = dict(reader.records)
        changed[(_KIND.SKILL_SCAN, "scan-ref")] = invalid
        with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
            module.VerificationAuthority(_SECRET, RecordingReader(changed)).issue(
                module.VerificationRequest(target=target, references=make_publish(), issued_at=_NOW)
            )
    with pytest.raises(evidence.EvidenceVerificationError) as captured:
        module.VerificationAuthority(b"z" * 32, RecordingReader()).verify(issued, target=target)
    assert str(captured.value) == _ERROR
    assert issued.signature not in str(captured.value)
    assert _SECRET.decode() not in str(captured.value)
    with pytest.raises(FrozenInstanceError):
        module.VerificationRequest(
            target=target, references=make_publish(), issued_at=_NOW
        ).target = make_target()
