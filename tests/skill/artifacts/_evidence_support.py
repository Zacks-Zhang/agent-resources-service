"""Skill 发布证据测试夹具：只在测试侧提供 D02 reader 替身。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, cast

from ars.domains.skill import (
    CallerScope,
    EvidenceKind,
    EvidenceRecord,
    EvidenceReference,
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
from ars.domains.skill.release_models import ReleaseRecovery

DEFAULT_SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
DEFAULT_NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
DEFAULT_CONTENT_DIGEST = "sha256:" + "a" * 64
SECRET = b"r2-verification-secret-at-least-32-bytes"


@dataclass(frozen=True, slots=True)
class EvidenceFixture:
    scope: CallerScope
    skill_id: str
    version_id: str
    content_digest: str
    lock_reference: str


DEFAULT_FIXTURE = EvidenceFixture(
    scope=DEFAULT_SCOPE,
    skill_id="skill-1",
    version_id="version-1",
    content_digest=DEFAULT_CONTENT_DIGEST,
    lock_reference="lock-1",
)


def record_digest(kind: EvidenceKind, reference_id: str) -> str:
    return file_digest(f"{kind.value}:{reference_id}".encode())


class StaticReader:
    def __init__(self, records: dict[tuple[str, str], EvidenceRecord]) -> None:
        self.records = records

    def load(
        self, *, scope: CallerScope, kind: EvidenceKind, reference_id: str
    ) -> EvidenceRecord | None:
        record = self.records.get((kind.value, reference_id))
        if record is None or record.scope.key != scope.key:
            return None
        return record


def make_records(
    *,
    fixture: EvidenceFixture = DEFAULT_FIXTURE,
    scan_verdict: ScanVerdict = ScanVerdict.PASSED,
) -> dict[tuple[str, str], EvidenceRecord]:
    def record(
        kind: EvidenceKind, reference_id: str, verdict: ScanVerdict | None = None
    ) -> EvidenceRecord:
        return EvidenceRecord(
            kind=kind,
            scope=fixture.scope,
            skill_id=fixture.skill_id,
            version_id=fixture.version_id,
            content_digest=fixture.content_digest,
            reference_id=reference_id,
            digest=record_digest(kind, reference_id),
            recorded_at=DEFAULT_NOW,
            lock_reference=fixture.lock_reference,
            verdict=verdict,
        )

    return {
        (EvidenceKind.DEPENDENCY_CLOSURE.value, "closure-1"): record(
            EvidenceKind.DEPENDENCY_CLOSURE, "closure-1"
        ),
        (EvidenceKind.SKILL_SCAN.value, "scan-1"): record(
            EvidenceKind.SKILL_SCAN, "scan-1", scan_verdict
        ),
        (EvidenceKind.SIGNATURE_PROVENANCE.value, "signature-1"): record(
            EvidenceKind.SIGNATURE_PROVENANCE, "signature-1"
        ),
    }


def make_evidence(
    records: dict[tuple[str, str], EvidenceRecord] | None = None,
) -> PublishEvidence:
    records = records or make_records()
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


def make_authority(
    records: dict[tuple[str, str], EvidenceRecord] | None = None,
) -> VerificationAuthority:
    return VerificationAuthority(secret=SECRET, reader=StaticReader(records or make_records()))


def make_proof(
    *,
    scope: CallerScope = DEFAULT_SCOPE,
    skill_id: str = "skill-1",
    version_id: str = "version-1",
    content_digest: str = DEFAULT_CONTENT_DIGEST,
    lock_reference: str = "lock-1",
) -> VerificationProof:
    records = make_records(
        fixture=replace(
            DEFAULT_FIXTURE,
            scope=scope,
            skill_id=skill_id,
            version_id=version_id,
            content_digest=content_digest,
            lock_reference=lock_reference,
        )
    )
    return make_authority(records).issue(
        VerificationRequest(
            target=EvidenceVerificationTarget(
                scope=scope,
                skill_id=skill_id,
                version_id=version_id,
                content_digest=content_digest,
                lock_reference=lock_reference,
            ),
            references=make_evidence(records),
            issued_at=DEFAULT_NOW,
        )
    )


def make_release_recovery(
    state: ReleaseState = ReleaseState.DRAFT, **changes: object
) -> ReleaseRecovery:
    base: dict[str, object] = {
        "caller": DEFAULT_SCOPE,
        "release_id": "release-1",
        "skill_id": "skill-1",
        "version_id": "version-1",
        "lock_reference": "lock-1",
        "state": state,
        "proof": (
            make_proof()
            if state in {ReleaseState.VERIFIED, ReleaseState.PUBLISHED, ReleaseState.DEPRECATED}
            else None
        ),
        "created_at": DEFAULT_NOW,
        "updated_at": DEFAULT_NOW,
    }
    base.update(changes)
    return cast(Any, ReleaseRecovery)(**base)


def make_final_release(
    state: ReleaseState = ReleaseState.PUBLISHED, **changes: object
) -> SkillRelease:
    recovery = make_release_recovery(state, **changes)
    return SkillRelease.rehydrate(
        recovery, verifier=make_authority(), content_digest=DEFAULT_CONTENT_DIGEST
    )
