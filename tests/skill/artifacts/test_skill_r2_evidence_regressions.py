from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime
from typing import Any, cast

import pytest
from _evidence_support import (
    ALT_DIGEST,
    DIGEST,
    FIELD_BY_KIND,
    KINDS,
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
from ars.domains.skill.artifact_scope import CallerScope
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/release_evidence.feature")

_ERROR = "release evidence verification failed"
_KIND = evidence.EvidenceKind
_INVALID_CASES = ("caller", "unverified", "failed-scan")


def _case() -> tuple[
    evidence.EvidenceVerificationTarget,
    evidence.PublishEvidence,
    dict[tuple[evidence.EvidenceKind, str], evidence.EvidenceRecord],
]:
    target = make_target()
    references = make_publish()
    return target, references, make_records(target, references)


def _invalid_skill_records() -> tuple[tuple[str, evidence.EvidenceRecord], ...]:
    target, references, records = _case()
    reference = cast(evidence.EvidenceReference, references.scan_report)
    base = records[(_KIND.SKILL_SCAN, reference.reference_id)]
    return (
        ("kind", replace(base, kind=_KIND.DEPENDENCY_CLOSURE, verdict=None)),
        ("caller", replace(base, scope=OTHER)),
        ("skill", replace(base, skill_id="other-skill")),
        ("version", replace(base, version_id="other-version")),
        ("content", replace(base, content_digest=ALT_DIGEST)),
        ("lock", replace(base, lock_reference="lock:8")),
        ("reference", replace(base, reference_id="other-scan-ref")),
        ("digest", replace(base, digest=ALT_DIGEST)),
        ("unverified", replace(base, verified=False)),
        ("failed-scan", replace(base, verdict=ScanState.FAILED)),
    )


@given("a complete verification target and recording evidence reader", target_fixture="context")
def complete_context() -> dict[str, Any]:
    target, references, records = _case()
    return {"target": target, "references": references, "reader": RecordingReader(records)}


@when("the resolver loads dependency closure, scan report, and signature provenance")
def resolve_complete(context: dict[str, Any]) -> None:
    resolver = evidence.EvidenceRecordResolver(cast(RecordingReader, context["reader"]))
    context["result"] = resolver.resolve(
        target=cast(evidence.EvidenceVerificationTarget, context["target"]),
        references=cast(evidence.PublishEvidence, context["references"]),
    )


@then("complete evidence is rebuilt from the returned records in fixed order")
def complete_result(context: dict[str, Any]) -> None:
    result = cast(evidence.PublishEvidence, context["result"])
    reader = cast(RecordingReader, context["reader"])
    assert result.complete and result.missing() == ()
    assert tuple(kind for _, kind, _ in reader.calls) == KINDS


@given("a verification target with one missing evidence reference", target_fixture="context")
def missing_context() -> dict[str, Any]:
    return {"reader": RecordingReader(), "target": make_target(), "references": make_publish()}


@when("resolution is attempted")
def attempt_resolution(context: dict[str, Any]) -> None:
    context["references"] = make_publish({_KIND.SKILL_SCAN: None})
    resolver = evidence.EvidenceRecordResolver(cast(RecordingReader, context["reader"]))
    with pytest.raises(evidence.EvidenceVerificationError) as captured:
        resolver.resolve(
            target=cast(evidence.EvidenceVerificationTarget, context["target"]),
            references=context["references"],
        )
    context["error"] = captured.value


@then("the domain rejects it without reading the reader")
def missing_result(context: dict[str, Any]) -> None:
    assert type(context["error"]) is evidence.EvidenceVerificationError
    assert str(context["error"]) == _ERROR
    assert cast(RecordingReader, context["reader"]).calls == []


@given("misbound, unverified, and failed scan record cases", target_fixture="context")
def invalid_context() -> dict[str, Any]:
    target, references, records = _case()
    reference = cast(evidence.EvidenceReference, references.scan_report)
    selected = tuple(item for item in _invalid_skill_records() if item[0] in _INVALID_CASES)
    cases: list[
        tuple[RecordingReader, evidence.EvidenceVerificationTarget, evidence.PublishEvidence]
    ] = []
    for _, invalid in selected:
        changed = dict(records)
        changed[(_KIND.SKILL_SCAN, reference.reference_id)] = invalid
        cases.append((RecordingReader(changed), target, references))
    return {"cases": cases}


@when("each invalid record is resolved")
def resolve_invalid(context: dict[str, Any]) -> None:
    errors: list[evidence.EvidenceVerificationError] = []
    for reader, target, references in cast(list[Any], context["cases"]):
        resolver = evidence.EvidenceRecordResolver(reader)
        with pytest.raises(evidence.EvidenceVerificationError) as captured:
            resolver.resolve(target=target, references=references)
        errors.append(captured.value)
    context["errors"] = errors


@then("every invalid record is rejected with the stable domain error")
def invalid_result(context: dict[str, Any]) -> None:
    errors = cast(list[evidence.EvidenceVerificationError], context["errors"])
    assert len(errors) == len(_INVALID_CASES)
    assert {type(error) for error in errors} == {evidence.EvidenceVerificationError}
    assert {str(error) for error in errors} == {_ERROR}


def test_value_models_are_frozen_slotted_and_deterministically_mapped() -> None:
    assert tuple(kind.value for kind in evidence.EvidenceKind) == (
        "dependency_closure",
        "skill_scan",
        "signature_provenance",
    )
    reference = make_reference(_KIND.SKILL_SCAN)
    assert reference.to_mapping() == {
        "kind": "skill_scan",
        "reference_id": "scan-ref",
        "digest": DIGEST,
    }
    assert list(reference.to_mapping()) == ["kind", "reference_id", "digest"]
    publish = make_publish()
    assert publish.complete and publish.missing() == ()
    assert list(publish.to_mapping()) == [
        "dependency_closure",
        "scan_report",
        "signature_provenance",
    ]
    assert publish.to_mapping()["scan_report"] == reference.to_mapping()
    for missing in KINDS:
        partial = make_publish({missing: None})
        assert not partial.complete and partial.missing() == (missing,)
        assert partial.to_mapping()[FIELD_BY_KIND[missing]] is None
    objects = (reference, publish, make_target(), make_record(_KIND.DEPENDENCY_CLOSURE))
    for value in objects:
        assert not hasattr(value, "__dict__")
    with pytest.raises(FrozenInstanceError):
        cast(Any, reference).reference_id = "changed"
    with pytest.raises(FrozenInstanceError):
        cast(Any, publish).scan_report = None


def test_reference_and_publish_validate_types_kinds_and_values() -> None:
    for bad_kind in ("skill_scan", None, 1):
        with pytest.raises(TypeError):
            evidence.EvidenceReference(cast(Any, bad_kind), "scan-ref", DIGEST)
    for bad in ("", " scan-ref", "scan-ref ", "scan\x00ref", 1):
        with pytest.raises(ValueError):
            make_reference(_KIND.SKILL_SCAN, reference_id=bad)
    for bad in ("sha256:" + "A" * 64, "sha1:" + "a" * 64, "", None):
        with pytest.raises(ValueError):
            make_reference(_KIND.SKILL_SCAN, digest=bad)
    for kind, field in FIELD_BY_KIND.items():
        wrong = make_reference(next(item for item in KINDS if item is not kind))
        with pytest.raises(ValueError):
            evidence.PublishEvidence(**{field: wrong})
        with pytest.raises(TypeError):
            evidence.PublishEvidence(**cast(Any, {field: object()}))


def test_target_validates_every_bound_field() -> None:
    target = make_target()
    assert (
        target.scope,
        target.skill_id,
        target.version_id,
        target.content_digest,
        target.lock_reference,
    ) == (OWNER, "skill-a", "version-a", DIGEST, "lock:7")
    with pytest.raises(TypeError):
        make_target(scope=object())
    for field in ("skill_id", "version_id"):
        for bad in ("", " value", "bad value", "bad/value", "a\x00b", None):
            with pytest.raises(ValueError):
                make_target(**{field: bad})
    for bad in ("sha256:" + "A" * 64, "sha1:" + "a" * 64, None):
        with pytest.raises(ValueError):
            make_target(content_digest=bad)
    for bad in ("", " lock:7", "lock:7 ", "lock\x007", 1):
        with pytest.raises(ValueError):
            make_target(lock_reference=bad)


def test_record_validates_verdict_and_strict_fields() -> None:
    records = tuple(make_record(kind) for kind in KINDS)
    assert [record.verdict for record in records] == [None, ScanState.PASSED, None]
    assert make_record(_KIND.SKILL_SCAN, verdict=ScanState.FAILED).verdict is ScanState.FAILED
    assert make_record(_KIND.SKILL_SCAN, verified=False).verified is False
    base = records[0]
    with pytest.raises(TypeError):
        replace(base, kind=cast(Any, "dependency_closure"))
    with pytest.raises(TypeError):
        replace(base, scope=cast(Any, object()))
    for field in ("skill_id", "version_id"):
        with pytest.raises(ValueError):
            replace(base, **{field: "bad value"})
    for field in ("content_digest", "digest"):
        with pytest.raises(ValueError):
            replace(base, **{field: "sha256:bad"})
    for field in ("reference_id", "lock_reference"):
        with pytest.raises(ValueError):
            replace(base, **{field: " bad"})
    with pytest.raises(ValueError):
        replace(base, recorded_at=datetime(2026, 12, 22, 2, 0))
    for bad in (1, 0, None, "true"):
        with pytest.raises(TypeError):
            replace(base, verified=cast(Any, bad))
    scan = records[1]
    for bad in (None, "passed", ScanState.PENDING, ScanState.RUNNING):
        with pytest.raises((TypeError, ValueError)):
            replace(scan, verdict=cast(Any, bad))
    for kind in (_KIND.DEPENDENCY_CLOSURE, _KIND.SIGNATURE_PROVENANCE):
        with pytest.raises(ValueError):
            replace(make_record(kind), verdict=ScanState.PASSED)


def test_resolver_reads_once_in_fixed_order_and_normalizes_from_records() -> None:
    target, references, records = _case()
    reader = RecordingReader(records)
    before_target = target
    before_references = references.to_mapping()
    before_records = dict(reader.records)
    result = evidence.EvidenceRecordResolver(reader).resolve(target=target, references=references)
    assert result.complete and result == references
    for field in FIELD_BY_KIND.values():
        assert getattr(result, field) is not getattr(references, field)
    assert reader.calls == [
        (target.scope, _KIND.DEPENDENCY_CLOSURE, "closure-ref"),
        (target.scope, _KIND.SKILL_SCAN, "scan-ref"),
        (target.scope, _KIND.SIGNATURE_PROVENANCE, "signature-ref"),
    ]
    assert target == before_target and references.to_mapping() == before_references
    assert reader.records == before_records
    assert cast(Any, evidence.EvidenceRecordReader).__protocol_attrs__ == frozenset({"load"})


@pytest.mark.parametrize("missing", KINDS)
def test_resolver_rejects_each_missing_reference_before_reads(
    missing: evidence.EvidenceKind,
) -> None:
    reader = RecordingReader()
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        evidence.EvidenceRecordResolver(reader).resolve(
            target=make_target(), references=make_publish({missing: None})
        )
    assert reader.calls == []


def test_resolver_rejects_missing_record_after_first_read() -> None:
    reader = RecordingReader()
    with pytest.raises(evidence.EvidenceVerificationError, match=_ERROR):
        evidence.EvidenceRecordResolver(reader).resolve(
            target=make_target(), references=make_publish()
        )
    assert reader.calls == [(OWNER, _KIND.DEPENDENCY_CLOSURE, "closure-ref")]


@pytest.mark.parametrize(("case", "invalid"), _invalid_skill_records())
def test_resolver_rejects_every_binding_verification_and_scan_failure(
    case: str, invalid: evidence.EvidenceRecord
) -> None:
    target, references, records = _case()
    scan_reference = cast(evidence.EvidenceReference, references.scan_report)
    changed = dict(records)
    changed[(_KIND.SKILL_SCAN, scan_reference.reference_id)] = invalid
    reader = RecordingReader(changed)
    before = references.to_mapping()
    with pytest.raises(evidence.EvidenceVerificationError) as captured:
        evidence.EvidenceRecordResolver(reader).resolve(target=target, references=references)
    assert case and type(captured.value) is evidence.EvidenceVerificationError
    assert str(captured.value) == _ERROR
    assert reader.calls == [
        (OWNER, _KIND.DEPENDENCY_CLOSURE, "closure-ref"),
        (OWNER, _KIND.SKILL_SCAN, "scan-ref"),
    ]
    assert references.to_mapping() == before


def test_resolver_rejects_wrong_input_types_before_reads() -> None:
    reader = RecordingReader()
    resolver = evidence.EvidenceRecordResolver(reader)
    with pytest.raises(TypeError):
        resolver.resolve(target=cast(Any, object()), references=make_publish())
    with pytest.raises(TypeError):
        resolver.resolve(target=make_target(), references=cast(Any, object()))
    assert reader.calls == []


def test_reader_programming_errors_are_not_reported_as_domain_rejections() -> None:
    class ExplodingReader:
        def load(
            self, *, scope: CallerScope, kind: evidence.EvidenceKind, reference_id: str
        ) -> evidence.EvidenceRecord | None:
            raise RuntimeError("reader programming error")

    with pytest.raises(RuntimeError, match="reader programming error"):
        evidence.EvidenceRecordResolver(ExplodingReader()).resolve(
            target=make_target(), references=make_publish()
        )

    target, references, records = _case()
    key = (_KIND.DEPENDENCY_CLOSURE, "closure-ref")
    changed: dict[tuple[evidence.EvidenceKind, str], Any] = dict(records)
    changed[key] = object()
    with pytest.raises(TypeError, match="EvidenceRecord"):
        evidence.EvidenceRecordResolver(RecordingReader(cast(Any, changed))).resolve(
            target=target, references=references
        )


def test_domain_error_is_a_value_error_without_echoing_binding_values() -> None:
    error = evidence.EvidenceVerificationError(_ERROR)
    assert isinstance(error, ValueError)
    assert "skill-a" not in str(error) and "closure-ref" not in str(error)
