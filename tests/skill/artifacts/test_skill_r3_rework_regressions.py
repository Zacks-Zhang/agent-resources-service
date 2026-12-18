"""R3-P1-1/R3-P2-1 最小根因回归。"""

from __future__ import annotations

import io
import lzma
import random
import string
import struct
import zipfile
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from _evidence_support import (
    DEFAULT_CONTENT_DIGEST,
    DEFAULT_NOW,
    DEFAULT_SCOPE,
    make_authority,
    make_evidence,
    make_proof,
    make_release_recovery,
)

from ars.domains.skill import (
    CallerScope,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    PublishEvidence,
    ReleaseState,
    ScanPolicy,
    ScanVerdict,
    SkillRelease,
    VerificationProof,
    scan_archive_bytes,
)
from ars.domains.skill.release_models import ReleaseRecovery
from ars.domains.skill.release_proof import (
    VerifiedEvidence,
    _consume_verified_capability,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
OTHER_DIGEST = "sha256:" + "b" * 64
FRONTMATTER = b"---\nname: demo\ndescription: lzma skill\n---\n"
SIGNATURE_FIELD = "_signature"


def _raw_release(proof: object) -> SkillRelease:
    return SkillRelease(
        caller=CallerScope(tenant_id="tenant-a", caller_id="caller-a"),
        release_id="release-1",
        skill_id="skill-1",
        version_id="version-1",
        lock_reference="lock-1",
        state=ReleaseState.VERIFIED,
        proof=cast(Any, proof),
        created_at=NOW,
        updated_at=NOW,
    )


def _forged_proof(base: VerificationProof) -> VerificationProof:
    proof = object.__new__(VerificationProof)
    for name, value in (
        ("_proof_id", "proof-forged"),
        ("_target", base.target),
        ("_evidence", make_evidence()),
        ("_issued_at", NOW),
        ("_signature", "0" * 64),
    ):
        object.__setattr__(proof, name, value)
    return proof


@pytest.mark.parametrize(
    "proof_kind",
    ["tampered_signature", "forged_object", "wrong_target"],
)
def test_public_constructor_cannot_bypass_proof_verifier(proof_kind: str) -> None:
    if proof_kind == "tampered_signature":
        proof = make_proof()
        object.__setattr__(proof, "_signature", "0" * 64)
    elif proof_kind == "forged_object":
        proof = _forged_proof(make_proof())
    else:
        proof = make_proof(content_digest=OTHER_DIGEST)

    with pytest.raises(ValueError, match="verifier-issued factory"):
        _raw_release(proof)


def test_rehydrate_rechecks_tampered_forged_and_wrong_target_proofs() -> None:
    authority = make_authority()
    valid = make_proof()
    tampered = VerificationProof.from_stored(
        proof_id=valid.proof_id,
        target=valid.target,
        evidence=valid.evidence,
        issued_at=valid.issued_at,
        signature="0" * 64,
    )
    forged = _forged_proof(valid)
    wrong_target = make_proof(content_digest=OTHER_DIGEST)

    for proof, content_digest in (
        (tampered, DEFAULT_CONTENT_DIGEST),
        (forged, DEFAULT_CONTENT_DIGEST),
        (wrong_target, DEFAULT_CONTENT_DIGEST),
    ):
        recovery = make_release_recovery(ReleaseState.VERIFIED, proof=proof)
        with pytest.raises(EvidenceVerificationError):
            SkillRelease.rehydrate(
                recovery,
                verifier=authority,
                content_digest=content_digest,
            )


def test_valid_issue_advance_to_mapping_and_rehydrate_round_trip() -> None:
    authority = make_authority()
    proof = make_proof()
    scanning = SkillRelease(
        caller=CallerScope(tenant_id="tenant-a", caller_id="caller-a"),
        release_id="release-1",
        skill_id="skill-1",
        version_id="version-1",
        lock_reference="lock-1",
        state=ReleaseState.SCANNING,
        proof=None,
        created_at=NOW,
        updated_at=NOW,
    )

    verified = scanning.advance(
        ReleaseState.VERIFIED,
        at=NOW,
        proof=proof,
        verifier=authority,
        content_digest=DEFAULT_CONTENT_DIGEST,
    )
    stored = VerificationProof.from_stored(
        proof_id=proof.proof_id,
        target=proof.target,
        evidence=proof.evidence,
        issued_at=proof.issued_at,
        signature=proof.signature,
    )
    restored = SkillRelease.rehydrate(
        ReleaseRecovery(
            caller=verified.caller,
            release_id=verified.release_id,
            skill_id=verified.skill_id,
            version_id=verified.version_id,
            lock_reference=verified.lock_reference,
            state=verified.state,
            proof=stored,
            created_at=verified.created_at,
            updated_at=verified.updated_at,
            published_at=verified.published_at,
            deprecated_at=verified.deprecated_at,
            revocation_reference=verified.revocation_reference,
        ),
        verifier=authority,
        content_digest=DEFAULT_CONTENT_DIGEST,
    )

    assert verified.to_mapping() == restored.to_mapping()
    assert restored.evidence == verified.evidence


def test_proof_and_capability_are_immutable_and_capability_cannot_be_constructed() -> None:
    proof = make_proof()
    with pytest.raises(AttributeError):
        setattr(proof, SIGNATURE_FIELD, "0" * 64)
    with pytest.raises(AttributeError):
        delattr(proof, SIGNATURE_FIELD)
    with pytest.raises(TypeError, match="VerificationAuthority"):
        VerifiedEvidence()

    capability = make_authority().verify(proof, target=VALID_TARGET)
    with pytest.raises(AttributeError):
        capability._target = VALID_TARGET
    with pytest.raises(AttributeError):
        delattr(capability, "_target")


VALID_TARGET = EvidenceVerificationTarget(
    scope=DEFAULT_SCOPE,
    skill_id="skill-1",
    version_id="version-1",
    content_digest=DEFAULT_CONTENT_DIGEST,
    lock_reference="lock-1",
)
OTHER_TARGET = EvidenceVerificationTarget(
    scope=DEFAULT_SCOPE,
    skill_id="skill-1",
    version_id="version-1",
    content_digest=OTHER_DIGEST,
    lock_reference="lock-1",
)


def test_capability_consumption_rejects_target_proof_and_reuse_mismatches() -> None:
    proof = make_proof()
    capability = make_authority().verify(proof, target=VALID_TARGET)
    wrong_target_proof = VerificationProof.from_stored(
        proof_id=proof.proof_id,
        target=OTHER_TARGET,
        evidence=proof.evidence,
        issued_at=proof.issued_at,
        signature=proof.signature,
    )
    tampered_signature = VerificationProof.from_stored(
        proof_id=proof.proof_id,
        target=VALID_TARGET,
        evidence=proof.evidence,
        issued_at=proof.issued_at,
        signature="0" * 64,
    )
    tampered_evidence = VerificationProof.from_stored(
        proof_id=proof.proof_id,
        target=VALID_TARGET,
        evidence=PublishEvidence(),
        issued_at=proof.issued_at,
        signature=proof.signature,
    )

    with pytest.raises(EvidenceVerificationError, match="does not match"):
        _consume_verified_capability(capability, target=OTHER_TARGET, proof=proof)
    with pytest.raises(EvidenceVerificationError, match="does not match"):
        _consume_verified_capability(
            capability, target=VALID_TARGET, proof=cast(Any, "not-a-proof")
        )
    with pytest.raises(EvidenceVerificationError, match="does not match"):
        _consume_verified_capability(capability, target=VALID_TARGET, proof=wrong_target_proof)
    with pytest.raises(EvidenceVerificationError, match="does not match"):
        _consume_verified_capability(capability, target=VALID_TARGET, proof=tampered_signature)
    with pytest.raises(EvidenceVerificationError, match="does not match"):
        _consume_verified_capability(capability, target=VALID_TARGET, proof=tampered_evidence)

    assert (
        _consume_verified_capability(capability, target=VALID_TARGET, proof=proof) == proof.evidence
    )
    with pytest.raises(EvidenceVerificationError, match="not issued"):
        _consume_verified_capability(capability, target=VALID_TARGET, proof=proof)


def test_can_advance_to_rejects_a_non_capability_verifier_result() -> None:
    class _WrongVerifier:
        def verify(self, proof: object, *, target: object) -> PublishEvidence:
            return PublishEvidence()

    release = SkillRelease(
        caller=DEFAULT_SCOPE,
        release_id="release-1",
        skill_id="skill-1",
        version_id="version-1",
        lock_reference="lock-1",
        state=ReleaseState.SCANNING,
        proof=None,
        created_at=DEFAULT_NOW,
        updated_at=DEFAULT_NOW,
    )

    assert not release.can_advance_to(
        ReleaseState.VERIFIED,
        proof=make_proof(),
        verifier=cast(Any, _WrongVerifier()),
        content_digest=DEFAULT_CONTENT_DIGEST,
    )


def test_untrusted_final_state_object_cannot_advance() -> None:
    release = SkillRelease(
        caller=DEFAULT_SCOPE,
        release_id="release-1",
        skill_id="skill-1",
        version_id="version-1",
        lock_reference="lock-1",
        state=ReleaseState.DRAFT,
        proof=None,
        created_at=DEFAULT_NOW,
        updated_at=DEFAULT_NOW,
    )
    object.__setattr__(release, "state", ReleaseState.PUBLISHED)

    assert not release.can_advance_to(ReleaseState.DEPRECATED)
    with pytest.raises(EvidenceVerificationError, match="not created by verifier factory"):
        release.advance(ReleaseState.DEPRECATED, at=NOW)

    object.__setattr__(release, "state", ReleaseState.VERIFIED)
    object.__setattr__(release, "proof", make_proof())
    assert not release.can_advance_to(ReleaseState.PUBLISHED)


def test_rehydrate_requires_verifier_for_final_and_accepts_early_state() -> None:
    with pytest.raises(ValueError, match="requires proof and verifier"):
        SkillRelease.rehydrate(make_release_recovery(ReleaseState.VERIFIED, proof=make_proof()))

    restored = SkillRelease.rehydrate(make_release_recovery(ReleaseState.DRAFT))
    assert restored.state is ReleaseState.DRAFT


def _corrupt_zip_lzma_skill() -> bytes:
    randomizer = random.Random(7)
    body = "".join(randomizer.choice(string.ascii_letters) for _ in range(20_000)).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_LZMA) as archive:
        archive.writestr("SKILL.md", FRONTMATTER + body)
    data = bytearray(buffer.getvalue())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.getinfo("SKILL.md")
        local_header = info.header_offset
        name_length, extra_length = struct.unpack_from("<HH", data, local_header + 26)
        payload_offset = local_header + 30 + name_length + extra_length
    data[payload_offset + 4] = 0
    return bytes(data)


def test_corrupt_zip_lzma_stream_returns_archive_invalid_under_default_policy() -> None:
    verdict, findings = scan_archive_bytes(_corrupt_zip_lzma_skill(), ScanPolicy())

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}


def test_lzma_error_during_zip_open_is_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_LZMA) as archive:
        archive.writestr("SKILL.md", FRONTMATTER + b"x" * 2_000)

    def fail_open(*args: object, **kwargs: object) -> object:
        raise lzma.LZMAError("corrupt lzma header")

    monkeypatch.setattr(zipfile.ZipFile, "open", fail_open)
    verdict, findings = scan_archive_bytes(buffer.getvalue(), ScanPolicy())

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}
