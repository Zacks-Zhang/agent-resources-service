"""R1 复核缺陷的根因回归：内存、证据、不可变、身份与扫描语义。"""

from __future__ import annotations

import io
import tarfile
import zipfile
from collections.abc import Sequence
from dataclasses import fields
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from _evidence_support import (
    DEFAULT_CONTENT_DIGEST,
    make_authority,
    make_proof,
)

from ars.domains.skill import (
    CallerScope,
    EvidenceKind,
    EvidenceReference,
    PublishEvidence,
    ReleaseState,
    ScanLimits,
    ScanPolicy,
    ScanVerdict,
    Skill,
    SkillRelease,
    SkillSource,
    SkillVersion,
    file_digest,
    manifest_digest,
)
from ars.domains.skill.scan_rules import ArchiveEntry, _scan_archive_bytes, scan_entries

FRONTMATTER = b"---\nname: demo\ndescription: demo skill\n---\nbody\n"
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
SCOPE_A = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
SCOPE_B = CallerScope(tenant_id="tenant-a", caller_id="caller-b")


def _zip(files: list[tuple[str, bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload, mode in files:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


def _tar(files: list[tuple[str, bytes, int]], links: Sequence[tuple[str, str]] = ()) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload, mode in files:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = mode
            archive.addfile(info, io.BytesIO(payload))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mode = 0o777
            archive.addfile(info)
    return buffer.getvalue()


def _reference(kind: EvidenceKind, identifier: str) -> EvidenceReference:
    return EvidenceReference(
        kind=kind,
        reference_id=identifier,
        digest=file_digest(identifier.encode()),
    )


def _evidence() -> PublishEvidence:
    return PublishEvidence(
        dependency_closure=_reference(EvidenceKind.DEPENDENCY_CLOSURE, "closure-1"),
        scan_report=_reference(EvidenceKind.SKILL_SCAN, "scan-1"),
        signature_provenance=_reference(EvidenceKind.SIGNATURE_PROVENANCE, "signature-1"),
    )


def _release(state: ReleaseState = ReleaseState.DRAFT, **changes: object) -> SkillRelease:
    base: dict[str, Any] = {
        "caller": SCOPE_A,
        "release_id": "release-1",
        "skill_id": "skill-1",
        "version_id": "version-1",
        "lock_reference": "lock-1",
        "state": state,
        "proof": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    base.update(changes)
    return SkillRelease(**base)


class TestImmutableAndCallerIdentity:
    def test_nested_manifest_cannot_be_mutated_after_version_construction(self) -> None:
        version = SkillVersion(
            caller=SCOPE_A,
            version_id="version-1",
            skill_id="skill-1",
            format_version="1.0",
            manifest={"metadata": {"labels": ["original"]}},
            entrypoint="SKILL.md",
            content_digest=file_digest(b"root"),
            source_revision="commit-1",
            scan_status=ScanVerdict.PASSED,
        )

        with pytest.raises(TypeError):
            cast(Any, version.manifest)["metadata"]["labels"][0] = "mutated"
        with pytest.raises(TypeError):
            cast(Any, version.manifest)["metadata"]["labels"] += ("mutated",)
        assert manifest_digest(version.manifest) == manifest_digest(
            {"metadata": {"labels": ["original"]}}
        )

    def test_scan_status_must_be_a_scan_verdict(self) -> None:
        with pytest.raises(TypeError):
            SkillVersion(
                caller=SCOPE_A,
                version_id="version-1",
                skill_id="skill-1",
                format_version="1.0",
                manifest={},
                entrypoint="SKILL.md",
                content_digest=file_digest(b"root"),
                source_revision="commit-1",
                scan_status=cast(Any, "approved"),
            )

    def test_domain_identity_keys_include_the_caller(self) -> None:
        skill_a = Skill(caller=SCOPE_A, skill_id="skill-1", name="Demo")
        source_a = SkillSource(
            caller=SCOPE_A,
            source_id="source-1",
            kind="git",
            namespace="registry.example",
        )
        source_b = SkillSource(
            caller=SCOPE_B,
            source_id="source-1",
            kind="git",
            namespace="registry.example",
        )
        version_a = SkillVersion(
            caller=SCOPE_A,
            version_id="version-1",
            skill_id="skill-1",
            format_version="1.0",
            manifest={},
            entrypoint="SKILL.md",
            content_digest=file_digest(b"root"),
            source_revision="commit-1",
            scan_status=ScanVerdict.PASSED,
        )
        version_b = SkillVersion(
            caller=SCOPE_B,
            version_id="version-1",
            skill_id="skill-1",
            format_version="1.0",
            manifest={},
            entrypoint="SKILL.md",
            content_digest=file_digest(b"root"),
            source_revision="commit-1",
            scan_status=ScanVerdict.PASSED,
        )
        release_b = _release(caller=SCOPE_B)

        assert skill_a.key == ("tenant-a", "caller-a", "skill-1")
        assert source_a.key == ("tenant-a", "caller-a", "source-1")
        assert version_a.key == ("tenant-a", "caller-a", "version-1")
        assert _release().key == ("tenant-a", "caller-a", "release-1")
        assert source_a.key != source_b.key
        assert version_a.key != version_b.key
        assert _release().key != release_b.key


class TestServerVerificationEvidence:
    def test_evidence_is_references_not_client_booleans(self) -> None:
        evidence = _evidence()

        assert evidence.complete is True
        assert evidence.missing() == ()
        assert not any(field.type is bool for field in fields(PublishEvidence))
        assert evidence.to_mapping()["scan_report"] == {
            "kind": "skill_scan",
            "reference_id": "scan-1",
            "digest": file_digest(b"scan-1"),
        }

    def test_partial_evidence_names_missing_server_records(self) -> None:
        evidence = PublishEvidence(
            dependency_closure=_reference(EvidenceKind.DEPENDENCY_CLOSURE, "closure-1"),
            scan_report=None,
            signature_provenance=None,
        )

        assert evidence.complete is False
        assert evidence.missing() == ("scan_report", "signature_provenance")

    def test_evidence_reference_kind_must_match_its_slot(self) -> None:
        with pytest.raises(ValueError, match="kind"):
            PublishEvidence(
                dependency_closure=_reference(EvidenceKind.SKILL_SCAN, "wrong-kind"),
            )

    @pytest.mark.parametrize(
        "state",
        [ReleaseState.VERIFIED, ReleaseState.PUBLISHED, ReleaseState.DEPRECATED],
    )
    def test_verified_states_cannot_be_constructed_without_complete_evidence(
        self, state: ReleaseState
    ) -> None:
        with pytest.raises(ValueError):
            _release(state)

    def test_scanning_release_requires_server_evidence_to_advance(self) -> None:
        release = _release(ReleaseState.SCANNING)

        assert release.can_advance_to(ReleaseState.VERIFIED) is False
        with pytest.raises(ValueError):
            release.advance(ReleaseState.VERIFIED, at=NOW)
        proof = make_proof()
        advanced = release.advance(
            ReleaseState.VERIFIED,
            at=NOW,
            proof=proof,
            verifier=make_authority(),
            content_digest=DEFAULT_CONTENT_DIGEST,
        )
        assert advanced.state is ReleaseState.VERIFIED
        assert advanced.evidence == proof.evidence

    def test_early_states_cannot_carry_verified_evidence(self) -> None:
        with pytest.raises(ValueError):
            _release(ReleaseState.DRAFT, proof=make_proof())


class TestScannerRework:
    def test_total_limit_is_checked_before_member_reads(self) -> None:
        data = _zip(
            [
                ("SKILL.md", FRONTMATTER, 0o100644),
                ("assets/big.bin", b"A" * 2_000_000, 0o100644),
            ]
        )
        policy = ScanPolicy(limits=ScanLimits(max_total_bytes=1))

        verdict, findings, read_bytes = _scan_archive_bytes(data, policy)

        assert verdict is ScanVerdict.FAILED
        assert "total_too_large" in {finding.code for finding in findings}
        assert read_bytes == 0

    def test_oversized_zip_symlink_target_is_not_fully_read(self) -> None:
        data = _zip(
            [
                ("SKILL.md", FRONTMATTER, 0o100644),
                ("link", b"A" * 2_000_000, 0o120777),
            ]
        )
        policy = ScanPolicy(limits=ScanLimits(max_file_bytes=1_024))

        verdict, findings, read_bytes = _scan_archive_bytes(data, policy)

        assert verdict is ScanVerdict.FAILED
        assert "file_too_large" in {finding.code for finding in findings}
        assert read_bytes == 0

    def test_oversized_tar_symlink_target_is_charged_to_the_read_budget(self) -> None:
        data = _tar(
            [("SKILL.md", FRONTMATTER, 0o644)],
            [("link", "A" * 2_000_000)],
        )
        policy = ScanPolicy(limits=ScanLimits(max_symlink_target_bytes=1_024))

        verdict, findings, read_bytes = _scan_archive_bytes(data, policy)

        assert verdict is ScanVerdict.FAILED
        assert "symlink_target_too_large" in {finding.code for finding in findings}
        assert len(FRONTMATTER) < read_bytes < policy.limits.max_total_bytes
        assert read_bytes < len(data)

    def test_expansion_ratio_uses_exact_cross_multiplication(self) -> None:
        entries = [
            ArchiveEntry(
                path="SKILL.md",
                size_bytes=201,
                compressed_size_bytes=2,
                content=FRONTMATTER,
            )
        ]

        verdict, findings = scan_entries(
            entries,
            ScanPolicy(limits=ScanLimits(max_expansion_ratio=100)),
        )

        assert verdict is ScanVerdict.FAILED
        assert "expansion_ratio" in {finding.code for finding in findings}

    def test_binary_assets_pass_utf8_validation(self) -> None:
        data = _zip(
            [
                ("SKILL.md", FRONTMATTER, 0o100644),
                ("assets/logo.png", b"\x89PNG\r\n\x1a\n\xff\xfe", 0o100644),
                ("assets/font.woff2", b"wOF2\x00\xff", 0o100644),
            ]
        )

        verdict, findings = scan_entries(
            [
                ArchiveEntry("SKILL.md", len(FRONTMATTER), content=FRONTMATTER),
                ArchiveEntry(
                    "assets/logo.png",
                    10,
                    content=b"\x89PNG\r\n\x1a\n\xff\xfe",
                ),
            ],
            ScanPolicy(),
        )

        assert verdict is ScanVerdict.PASSED
        assert findings == []
        archive_verdict, archive_findings = _scan_archive_bytes(data, ScanPolicy())[:2]
        assert archive_verdict is ScanVerdict.PASSED
        assert archive_findings == []

    @pytest.mark.parametrize(
        "path",
        ["SKILL.md", "references/notes.md", "scripts/run.sh"],
    )
    def test_text_roles_still_require_valid_utf8(self, path: str) -> None:
        payload = b"\xff\xfe"
        entries = [ArchiveEntry(path, len(payload), content=payload)]
        if path != "SKILL.md":
            entries.insert(0, ArchiveEntry("SKILL.md", len(FRONTMATTER), content=FRONTMATTER))

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "invalid_utf8" in {finding.code for finding in findings}

    def test_hidden_executable_mode_is_rejected_without_a_shebang(self) -> None:
        data = _zip(
            [
                ("SKILL.md", FRONTMATTER, 0o100644),
                (".hidden/run", b"\x7fELF\x02\x01\x01", 0o100755),
            ]
        )

        verdict, findings, _ = _scan_archive_bytes(data, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "hidden_executable" in {finding.code for finding in findings}

    def test_tar_hidden_binary_signature_is_rejected(self) -> None:
        data = _tar(
            [
                ("SKILL.md", FRONTMATTER, 0o644),
                (".hidden/run", b"\xca\xfe\xba\xbe\x00\x00", 0o644),
            ]
        )

        verdict, findings, _ = _scan_archive_bytes(data, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "hidden_executable" in {finding.code for finding in findings}

    def test_entrypoint_symlink_is_rejected_instead_of_skipping_frontmatter(self) -> None:
        data = _tar(
            [("notes.txt", b"no frontmatter\n", 0o644)],
            [("SKILL.md", "notes.txt")],
        )

        verdict, findings, _ = _scan_archive_bytes(data, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "entrypoint_symlink" in {finding.code for finding in findings}

    @pytest.mark.parametrize(
        "frontmatter",
        [
            b"---\n{hooks: post_install}\n---\n",
            b'---\n"\\u0068ooks": post_install\n---\n',
            b"---\nhooks: a\nhooks: b\n---\n",
        ],
    )
    def test_yaml_semantics_and_duplicate_keys_cannot_bypass_frontmatter_scan(
        self, frontmatter: bytes
    ) -> None:
        entries = [ArchiveEntry("SKILL.md", len(frontmatter), content=frontmatter)]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in {finding.code for finding in findings}

    def test_frontmatter_limit_applies_to_the_section_not_the_whole_entrypoint(self) -> None:
        payload = b"---\nname: demo\n---\n" + b"x" * 1_000
        entries = [ArchiveEntry("SKILL.md", len(payload), content=payload)]
        policy = ScanPolicy(
            limits=ScanLimits(max_frontmatter_bytes=64, max_file_bytes=2_000, max_total_bytes=2_000)
        )

        verdict, findings = scan_entries(entries, policy)

        assert verdict is ScanVerdict.PASSED
        assert findings == []
