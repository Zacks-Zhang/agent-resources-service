"""发布状态机、服务端证据引用与正交撤销建模测试。"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from _evidence_support import (
    DEFAULT_CONTENT_DIGEST,
    make_authority,
    make_evidence,
    make_proof,
)

from ars.domains.skill import (
    CallerScope,
    EvidenceKind,
    EvidenceReference,
    PublishEvidence,
    ReleaseState,
    RevocationFactReference,
    SkillRelease,
    file_digest,
    next_states,
)
from ars.domains.skill.release_models import ReleaseRecovery

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
WATERMARK = 7
INDEX_WATERMARK = 3
STATE_FIELD = "state"


def _reference(kind: EvidenceKind, identifier: str) -> EvidenceReference:
    return EvidenceReference(
        kind=kind,
        reference_id=identifier,
        digest=file_digest(identifier.encode()),
    )


COMPLETE = make_evidence()


def _release(state: ReleaseState = ReleaseState.DRAFT, **changes: object) -> SkillRelease:
    base: dict[str, Any] = {
        "caller": SCOPE,
        "release_id": "release-1",
        "skill_id": "skill-1",
        "version_id": "version-1",
        "lock_reference": "lock-1",
        "state": state,
        "proof": (make_proof() if state.value in {"verified", "published", "deprecated"} else None),
        "created_at": NOW,
        "updated_at": NOW,
    }
    base.update(changes)
    if state in {ReleaseState.VERIFIED, ReleaseState.PUBLISHED, ReleaseState.DEPRECATED}:
        return SkillRelease.rehydrate(
            ReleaseRecovery(**base),
            verifier=make_authority(),
            content_digest=DEFAULT_CONTENT_DIGEST,
        )
    return SkillRelease(**base)


class TestReleaseStateMachine:
    def test_state_machine_follows_the_fixed_order(self) -> None:
        assert next_states(ReleaseState.DRAFT) == (ReleaseState.RESOLVING,)
        assert next_states(ReleaseState.RESOLVING) == (ReleaseState.SCANNING,)
        assert next_states(ReleaseState.SCANNING) == (ReleaseState.VERIFIED,)
        assert next_states(ReleaseState.VERIFIED) == (ReleaseState.PUBLISHED,)
        assert next_states(ReleaseState.PUBLISHED) == (ReleaseState.DEPRECATED,)
        assert next_states(ReleaseState.DEPRECATED) == ()

    def test_every_node_is_reachable_in_order(self) -> None:
        state = ReleaseState.DRAFT
        visited = [state]
        while next_states(state):
            state = next_states(state)[0]
            visited.append(state)

        assert visited == [
            ReleaseState.DRAFT,
            ReleaseState.RESOLVING,
            ReleaseState.SCANNING,
            ReleaseState.VERIFIED,
            ReleaseState.PUBLISHED,
            ReleaseState.DEPRECATED,
        ]

    def test_next_states_rejects_non_state(self) -> None:
        with pytest.raises(TypeError):
            next_states(cast(Any, "draft"))

    def test_release_advances_through_every_node_with_server_evidence(self) -> None:
        release = _release()
        release = release.advance(ReleaseState.RESOLVING, at=NOW)
        release = release.advance(ReleaseState.SCANNING, at=NOW)
        release = release.advance(
            ReleaseState.VERIFIED,
            at=NOW,
            proof=make_proof(),
            verifier=make_authority(),
            content_digest=DEFAULT_CONTENT_DIGEST,
        )
        release = release.advance(ReleaseState.PUBLISHED, at=NOW)
        release = release.advance(ReleaseState.DEPRECATED, at=NOW)

        assert release.state is ReleaseState.DEPRECATED
        assert release.published_at == NOW
        assert release.deprecated_at == NOW

    def test_skipping_a_node_is_rejected(self) -> None:
        release = _release(ReleaseState.DRAFT)

        assert not release.can_advance_to(ReleaseState.SCANNING)
        assert not release.can_advance_to(ReleaseState.PUBLISHED)

    def test_advance_rejects_skipping_a_node(self) -> None:
        with pytest.raises(ValueError):
            _release(ReleaseState.DRAFT).advance(ReleaseState.SCANNING, at=NOW)

    def test_can_advance_to_a_non_verified_successor(self) -> None:
        assert _release(ReleaseState.DRAFT).can_advance_to(ReleaseState.RESOLVING)

    def test_deprecated_is_terminal(self) -> None:
        release = _release(ReleaseState.DEPRECATED)

        assert not release.can_advance_to(ReleaseState.DRAFT)
        assert not release.can_advance_to(ReleaseState.PUBLISHED)

    def test_verified_requires_matching_server_proof(self) -> None:
        release = _release(ReleaseState.SCANNING)
        proof = make_proof()
        authority = make_authority()

        assert not release.can_advance_to(ReleaseState.VERIFIED)
        assert release.can_advance_to(
            ReleaseState.VERIFIED,
            proof=proof,
            verifier=authority,
            content_digest=DEFAULT_CONTENT_DIGEST,
        )
        with pytest.raises(ValueError):
            release.advance(ReleaseState.VERIFIED, at=NOW)

    def test_can_advance_rejects_invalid_proof_and_proof_is_only_for_verified(self) -> None:
        release = _release(ReleaseState.SCANNING)
        wrong_proof = make_proof(content_digest="sha256:" + "b" * 64)

        assert not release.can_advance_to(
            ReleaseState.VERIFIED,
            proof=wrong_proof,
            verifier=make_authority(),
            content_digest=DEFAULT_CONTENT_DIGEST,
        )
        with pytest.raises(ValueError, match="only accepted"):
            _release(ReleaseState.DRAFT).advance(ReleaseState.RESOLVING, at=NOW, proof=make_proof())

    def test_advance_rejects_a_verifier_that_returns_different_evidence(self) -> None:
        class _WrongVerifier:
            def verify(self, proof: object, *, target: object) -> PublishEvidence:
                return PublishEvidence()

        with pytest.raises(ValueError, match="not issued"):
            _release(ReleaseState.SCANNING).advance(
                ReleaseState.VERIFIED,
                at=NOW,
                proof=make_proof(),
                verifier=cast(Any, _WrongVerifier()),
                content_digest=DEFAULT_CONTENT_DIGEST,
            )

    def test_incomplete_evidence_names_the_missing_facts(self) -> None:
        evidence = PublishEvidence(
            dependency_closure=None,
            scan_report=_reference(EvidenceKind.SKILL_SCAN, "scan-1"),
            signature_provenance=None,
        )

        assert evidence.missing() == ("dependency_closure", "signature_provenance")
        assert evidence.complete is False

    def test_complete_evidence_reports_no_missing_facts(self) -> None:
        assert COMPLETE.missing() == ()
        assert COMPLETE.complete is True

    def test_evidence_rejects_a_reference_with_the_wrong_slot_kind(self) -> None:
        with pytest.raises(ValueError, match="kind"):
            PublishEvidence(
                dependency_closure=_reference(EvidenceKind.SKILL_SCAN, "scan-1"),
                scan_report=_reference(EvidenceKind.SKILL_SCAN, "scan-1"),
                signature_provenance=_reference(EvidenceKind.SIGNATURE_PROVENANCE, "sig-1"),
            )


class TestSkillRelease:
    def test_release_pins_both_the_root_version_and_the_lock(self) -> None:
        release = _release()

        assert release.version_id == "version-1"
        assert release.lock_reference == "lock-1"
        assert release.key == ("tenant-a", "caller-a", "release-1")

    def test_release_without_lock_reference_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            _release(lock_reference="")

    def test_release_is_immutable(self) -> None:
        release = _release()

        with pytest.raises(FrozenInstanceError):
            setattr(release, STATE_FIELD, ReleaseState.PUBLISHED)

    def test_release_to_mapping_exposes_contract_fields(self) -> None:
        payload = _release().to_mapping()

        assert payload["state"] == "draft"
        assert payload["lock_reference"] == "lock-1"
        assert payload["published_at"] is None
        assert payload["evidence"] is None
        assert payload["revocation_index_ref"] is None

    def test_release_rejects_invalid_timestamps(self) -> None:
        with pytest.raises(ValueError):
            _release(created_at=datetime(2026, 12, 16, 12, 0))

    def test_release_accepts_published_and_deprecated_timestamps(self) -> None:
        release = _release(ReleaseState.PUBLISHED, published_at=NOW, deprecated_at=NOW)

        assert release.published_at == NOW
        assert release.deprecated_at == NOW

    def test_release_rejects_a_malformed_revocation_reference(self) -> None:
        with pytest.raises(TypeError):
            _release(revocation_reference=cast(Any, "index-1"))

    def test_public_constructor_rejects_verified_state_even_with_mismatched_proof(self) -> None:
        with pytest.raises(ValueError, match="verifier-issued factory"):
            SkillRelease(
                caller=SCOPE,
                release_id="release-1",
                skill_id="skill-1",
                version_id="version-1",
                lock_reference="lock-1",
                state=ReleaseState.VERIFIED,
                proof=make_proof(skill_id="skill-2"),
                created_at=NOW,
                updated_at=NOW,
            )


class TestOrthogonalRevocation:
    def test_no_release_or_version_field_carries_a_revoked_status(self) -> None:
        release_fields = {item.name for item in fields(SkillRelease)}
        reference_fields = {item.name for item in fields(RevocationFactReference)}

        assert not {name for name in release_fields if "revoked" in name}
        assert not {name for name in reference_fields if "revoked" in name}

    def test_revocation_reference_carries_only_an_index_pointer(self) -> None:
        reference = RevocationFactReference(
            index_ref=f"skill-revocation-index:{WATERMARK}",
            index_digest="sha256:" + "a" * 64,
            watermark=WATERMARK,
        )

        assert reference.index_ref == f"skill-revocation-index:{WATERMARK}"
        assert reference.watermark == WATERMARK
        assert not hasattr(reference, "revoked")

    def test_revocation_reference_validates_its_parts(self) -> None:
        with pytest.raises(ValueError):
            RevocationFactReference(index_ref="", index_digest="sha256:" + "a" * 64, watermark=1)
        with pytest.raises(ValueError):
            RevocationFactReference(index_ref="index", index_digest="not-a-digest", watermark=1)
        with pytest.raises(ValueError):
            RevocationFactReference(
                index_ref="index", index_digest="sha256:" + "a" * 64, watermark=0
            )

    def test_release_can_point_at_the_revocation_fact_index(self) -> None:
        reference = RevocationFactReference(
            index_ref="skill-revocation-index:3",
            index_digest="sha256:" + "b" * 64,
            watermark=INDEX_WATERMARK,
        )

        release = _release(revocation_reference=reference)
        payload = release.to_mapping()

        assert release.revocation_reference is reference
        assert payload["revocation_index_ref"] == "skill-revocation-index:3"
        assert payload["revocation_watermark"] == INDEX_WATERMARK
