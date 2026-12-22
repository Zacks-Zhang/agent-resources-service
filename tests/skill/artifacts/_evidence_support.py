from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from ars.domains.skill import release_evidence as evidence
from ars.domains.skill.artifact_scope import CallerScope
from ars.domains.skill.scan_types import ScanState

KINDS = (
    evidence.EvidenceKind.DEPENDENCY_CLOSURE,
    evidence.EvidenceKind.SKILL_SCAN,
    evidence.EvidenceKind.SIGNATURE_PROVENANCE,
)
FIELD_BY_KIND = {
    evidence.EvidenceKind.DEPENDENCY_CLOSURE: "dependency_closure",
    evidence.EvidenceKind.SKILL_SCAN: "scan_report",
    evidence.EvidenceKind.SIGNATURE_PROVENANCE: "signature_provenance",
}
OWNER = CallerScope("tenant-a", "caller-a")
OTHER = CallerScope("tenant-a", "caller-b")
DIGEST = "sha256:" + "a" * 64
ALT_DIGEST = "sha256:" + "b" * 64
RECORDED_AT = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)
REFERENCE_IDS = {
    evidence.EvidenceKind.DEPENDENCY_CLOSURE: "closure-ref",
    evidence.EvidenceKind.SKILL_SCAN: "scan-ref",
    evidence.EvidenceKind.SIGNATURE_PROVENANCE: "signature-ref",
}


def make_reference(kind: evidence.EvidenceKind, **overrides: Any) -> evidence.EvidenceReference:
    values: dict[str, Any] = {
        "kind": kind,
        "reference_id": REFERENCE_IDS[kind],
        "digest": DIGEST,
    }
    values.update(overrides)
    return evidence.EvidenceReference(**values)


def make_publish(
    references: Mapping[evidence.EvidenceKind, evidence.EvidenceReference | None] | None = None,
) -> evidence.PublishEvidence:
    selected: dict[evidence.EvidenceKind, evidence.EvidenceReference | None] = {
        kind: make_reference(kind) for kind in KINDS
    }
    if references is not None:
        selected.update(references)
    return evidence.PublishEvidence(
        dependency_closure=selected[evidence.EvidenceKind.DEPENDENCY_CLOSURE],
        scan_report=selected[evidence.EvidenceKind.SKILL_SCAN],
        signature_provenance=selected[evidence.EvidenceKind.SIGNATURE_PROVENANCE],
    )


def make_target(**overrides: Any) -> evidence.EvidenceVerificationTarget:
    values: dict[str, Any] = {
        "scope": OWNER,
        "skill_id": "skill-a",
        "version_id": "version-a",
        "content_digest": DIGEST,
        "lock_reference": "lock:7",
    }
    values.update(overrides)
    return evidence.EvidenceVerificationTarget(**values)


def make_record(kind: evidence.EvidenceKind, **overrides: Any) -> evidence.EvidenceRecord:
    values: dict[str, Any] = {
        "kind": kind,
        "scope": OWNER,
        "skill_id": "skill-a",
        "version_id": "version-a",
        "content_digest": DIGEST,
        "reference_id": REFERENCE_IDS[kind],
        "digest": DIGEST,
        "recorded_at": RECORDED_AT,
        "lock_reference": "lock:7",
        "verified": True,
        "verdict": ScanState.PASSED if kind is evidence.EvidenceKind.SKILL_SCAN else None,
    }
    values.update(overrides)
    return evidence.EvidenceRecord(**values)


def make_records(
    target: evidence.EvidenceVerificationTarget, references: evidence.PublishEvidence
) -> dict[tuple[evidence.EvidenceKind, str], evidence.EvidenceRecord]:
    records: dict[tuple[evidence.EvidenceKind, str], evidence.EvidenceRecord] = {}
    for kind in KINDS:
        reference = getattr(references, FIELD_BY_KIND[kind])
        if reference is None:
            continue
        records[(kind, reference.reference_id)] = make_record(
            kind,
            scope=target.scope,
            skill_id=target.skill_id,
            version_id=target.version_id,
            content_digest=target.content_digest,
            reference_id=reference.reference_id,
            digest=reference.digest,
            lock_reference=target.lock_reference,
        )
    return records


class RecordingReader:
    def __init__(
        self,
        records: Mapping[tuple[evidence.EvidenceKind, str], evidence.EvidenceRecord | None]
        | None = None,
    ) -> None:
        self.records = {} if records is None else dict(records)
        self.calls: list[tuple[CallerScope, evidence.EvidenceKind, str]] = []

    def load(
        self, *, scope: CallerScope, kind: evidence.EvidenceKind, reference_id: str
    ) -> evidence.EvidenceRecord | None:
        self.calls.append((scope, kind, reference_id))
        return self.records.get((kind, reference_id))
