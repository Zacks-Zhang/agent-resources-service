"""删除语义与撤销事实派生测试。"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

import pytest

from ars.domains.skill import (
    CallerScope,
    EvidenceKind,
    EvidenceReference,
    PublishEvidence,
    ReleaseState,
    RevocationFact,
    SkillRelease,
    is_revoked,
    plan_deletion,
    revocation_reference,
)
from ars.domains.skill.release_deletion import DeletionPlan

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
OTHER = CallerScope(tenant_id="tenant-a", caller_id="caller-b")
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
SEQUENCE = 2


def _release() -> SkillRelease:
    return SkillRelease(
        caller=SCOPE,
        release_id="release-1",
        skill_id="skill-1",
        version_id="version-1",
        lock_reference="lock-1",
        state=ReleaseState.PUBLISHED,
        evidence=PublishEvidence(
            dependency_closure=EvidenceReference(
                kind=EvidenceKind.DEPENDENCY_CLOSURE,
                reference_id="closure-1",
                digest=DIGEST_A,
            ),
            scan_report=EvidenceReference(
                kind=EvidenceKind.SKILL_SCAN,
                reference_id="scan-1",
                digest=DIGEST_B,
            ),
            signature_provenance=EvidenceReference(
                kind=EvidenceKind.SIGNATURE_PROVENANCE,
                reference_id="signature-1",
                digest=DIGEST_C,
            ),
        ),
        created_at=NOW,
        updated_at=NOW,
    )


def _fact(
    digest: str = DIGEST_A,
    *,
    scope: CallerScope = SCOPE,
    sequence: int = 1,
) -> RevocationFact:
    return RevocationFact(
        scope=scope,
        revocation_id="revocation-1",
        subject_digest=digest,
        reason="ARTIFACT_COMPROMISE",
        evidence_ref="s3://evidence/1",
        recorded_at=NOW,
        sequence=sequence,
    )


class TestRevocationFacts:
    def test_fact_records_scope_subject_reason_evidence_and_monotonic_sequence(self) -> None:
        fact = _fact()

        assert fact.scope is SCOPE
        assert fact.subject_digest == DIGEST_A
        assert fact.reason == "ARTIFACT_COMPROMISE"
        assert fact.evidence_ref == "s3://evidence/1"
        assert fact.sequence == 1

    def test_revoked_is_derived_from_the_facts_not_from_a_status_field(self) -> None:
        facts = (_fact(DIGEST_A),)

        assert is_revoked(SCOPE, DIGEST_A, facts)
        assert not is_revoked(SCOPE, DIGEST_B, facts)

    def test_facts_from_another_caller_are_not_visible(self) -> None:
        facts = (_fact(DIGEST_A, scope=OTHER),)

        assert not is_revoked(SCOPE, DIGEST_A, facts)
        assert is_revoked(OTHER, DIGEST_A, facts)

    def test_no_facts_means_not_revoked(self) -> None:
        assert not is_revoked(SCOPE, DIGEST_A, ())

    def test_fact_rejects_invalid_fields(self) -> None:
        with pytest.raises(ValueError):
            RevocationFact(
                scope=SCOPE,
                revocation_id="revocation-1",
                subject_digest="not-a-digest",
                reason="r",
                evidence_ref="e",
                recorded_at=NOW,
                sequence=1,
            )
        with pytest.raises(ValueError):
            RevocationFact(
                scope=SCOPE,
                revocation_id="revocation-1",
                subject_digest=DIGEST_A,
                reason="",
                evidence_ref="e",
                recorded_at=NOW,
                sequence=1,
            )
        with pytest.raises(ValueError):
            RevocationFact(
                scope=SCOPE,
                revocation_id="revocation-1",
                subject_digest=DIGEST_A,
                reason="r",
                evidence_ref="e",
                recorded_at=NOW,
                sequence=0,
            )

    def test_fact_rejects_a_non_positive_sequence(self) -> None:
        with pytest.raises(ValueError):
            RevocationFact(
                scope=SCOPE,
                revocation_id="revocation-1",
                subject_digest=DIGEST_A,
                reason="r",
                evidence_ref="e",
                recorded_at=NOW,
                sequence=-1,
            )


class TestRevocationReference:
    def test_reference_is_derived_from_the_facts(self) -> None:
        reference = revocation_reference((_fact(DIGEST_A, sequence=SEQUENCE),))

        assert reference is not None
        assert reference.watermark == SEQUENCE
        assert reference.index_ref == f"skill-revocation-index:{SEQUENCE}"
        assert reference.index_digest.startswith("sha256:")

    def test_reference_is_none_without_facts(self) -> None:
        assert revocation_reference(()) is None

    def test_reference_digest_changes_with_the_fact_set(self) -> None:
        first = revocation_reference((_fact(DIGEST_A),))
        second = revocation_reference((_fact(DIGEST_B),))

        assert first is not None
        assert second is not None
        assert first.index_digest != second.index_digest


class TestDeletionPlan:
    def test_plan_blocks_resolves_before_scheduling_cleanup(self) -> None:
        plan = plan_deletion(
            _release(),
            blocked_at=NOW,
            artifact_digests=(DIGEST_A, DIGEST_B),
            retained_digests=(),
        )

        assert plan.blocked_at == NOW
        assert plan.cleanup_candidate_digests == (DIGEST_A, DIGEST_B)
        assert plan.retained_digests == ()
        assert plan.cleanup_scheduled_at is None

    def test_retained_artifacts_are_never_cleanup_candidates(self) -> None:
        plan = plan_deletion(
            _release(),
            blocked_at=NOW,
            artifact_digests=(DIGEST_A, DIGEST_B, DIGEST_C),
            retained_digests=(DIGEST_B,),
        )

        assert plan.retained_digests == (DIGEST_B,)
        assert plan.cleanup_candidate_digests == (DIGEST_A, DIGEST_C)
        assert DIGEST_B not in plan.cleanup_candidate_digests

    def test_cleanup_of_a_retained_artifact_is_refused(self) -> None:
        with pytest.raises(ValueError, match="retained artifacts"):
            DeletionPlan(
                release_id="release-1",
                blocked_at=NOW,
                cleanup_candidate_digests=(DIGEST_A,),
                retained_digests=(DIGEST_A,),
            )

    def test_plan_rejects_invalid_digests(self) -> None:
        with pytest.raises(ValueError):
            plan_deletion(
                _release(),
                blocked_at=NOW,
                artifact_digests=("not-a-digest",),
                retained_digests=(),
            )

    def test_plan_rejects_a_naive_timestamp(self) -> None:
        with pytest.raises(ValueError):
            plan_deletion(
                _release(),
                blocked_at=datetime(2026, 12, 16, 12, 0),
                artifact_digests=(),
                retained_digests=(),
            )

    def test_plan_rejects_a_non_release(self) -> None:
        with pytest.raises(TypeError):
            plan_deletion(
                cast(Any, "release-1"),
                blocked_at=NOW,
                artifact_digests=(),
                retained_digests=(),
            )

    def test_cleanup_can_be_scheduled_after_the_block(self) -> None:
        plan = DeletionPlan(
            release_id="release-1",
            blocked_at=NOW,
            cleanup_candidate_digests=(DIGEST_A,),
            retained_digests=(),
            cleanup_scheduled_at=NOW,
        )

        assert plan.cleanup_scheduled_at == NOW

    def test_plan_rejects_a_naive_cleanup_timestamp(self) -> None:
        with pytest.raises(ValueError):
            DeletionPlan(
                release_id="release-1",
                blocked_at=NOW,
                cleanup_candidate_digests=(),
                retained_digests=(),
                cleanup_scheduled_at=datetime(2026, 12, 16, 12, 0),
            )
