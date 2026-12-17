"""Skill 扫描防护测试：七类恶意内容与四项上限。"""

from __future__ import annotations

import io
import tarfile
import zipfile
from typing import Any, cast

import pytest

from ars.domains.skill import ScanFinding, ScanLimits, ScanPolicy, ScanVerdict, scan_archive_bytes
from ars.domains.skill.scan_rules import ArchiveEntry, scan_entries

FRONTMATTER = "---\nname: demo\ndescription: demo skill\n---\nbody\n"


def _zip(entries: list[tuple[str, bytes]], *, compress: bool = True) -> bytes:
    buffer = io.BytesIO()
    mode = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buffer, "w", mode) as archive:
        for name, payload in entries:
            archive.writestr(name, payload)
    return buffer.getvalue()


def _tar(files: list[tuple[str, bytes]], symlinks: list[tuple[str, str]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in files:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
        for name, target in symlinks:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return buffer.getvalue()


def _codes(verdict: ScanVerdict, findings: list[ScanFinding]) -> set[str]:
    assert verdict is ScanVerdict.FAILED
    return {finding.code for finding in findings}


class TestScanProtections:
    def test_clean_archive_passes(self) -> None:
        data = _zip([("SKILL.md", FRONTMATTER.encode()), ("references/notes.md", b"notes")])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert verdict is ScanVerdict.PASSED
        assert findings == []

    def test_zip_slip_is_rejected(self) -> None:
        data = _zip([("../evil.txt", b"x"), ("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "zip_slip" in _codes(verdict, findings)

    def test_absolute_path_is_rejected(self) -> None:
        data = _zip([("/etc/passwd", b"x"), ("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "zip_slip" in _codes(verdict, findings)

    def test_symlink_escape_is_rejected(self) -> None:
        data = _tar(
            [("SKILL.md", FRONTMATTER.encode())],
            [("link", "../../etc/passwd")],
        )

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "symlink_escape" in _codes(verdict, findings)

    def test_absolute_symlink_is_rejected(self) -> None:
        data = _tar([("SKILL.md", FRONTMATTER.encode())], [("link", "/etc/passwd")])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "symlink_escape" in _codes(verdict, findings)

    def test_duplicate_path_is_rejected(self) -> None:
        data = _zip([("a.txt", b"1"), ("a.txt", b"2"), ("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "duplicate_path" in _codes(verdict, findings)

    def test_expansion_ratio_is_rejected(self) -> None:
        data = _zip([("SKILL.md", FRONTMATTER.encode()), ("big.bin", b"A" * 2_000_000)])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "expansion_ratio" in _codes(verdict, findings)

    def test_invalid_utf8_is_rejected(self) -> None:
        data = _zip([("references/notes.txt", b"\xff\xfe"), ("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "invalid_utf8" in _codes(verdict, findings)

    def test_hidden_executable_is_rejected(self) -> None:
        data = _zip([(".hidden/x", b"#!/bin/sh\n"), ("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "hidden_executable" in _codes(verdict, findings)

    def test_malicious_frontmatter_is_rejected(self) -> None:
        data = _zip([("SKILL.md", b"---\nallowed-tools: [Bash]\n---\n")])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "malicious_frontmatter" in _codes(verdict, findings)

    def test_missing_frontmatter_is_rejected(self) -> None:
        data = _zip([("SKILL.md", b"no frontmatter here\n")])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "frontmatter_missing" in _codes(verdict, findings)

    def test_missing_entrypoint_is_rejected(self) -> None:
        data = _zip([("other.txt", b"x")])

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert "entrypoint_missing" in _codes(verdict, findings)


class TestScanLimits:
    def test_file_count_limit_is_enforced(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_files=1))
        data = _zip([("a.txt", b"1"), ("b.txt", b"2"), ("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, policy)

        assert "too_many_files" in _codes(verdict, findings)

    def test_single_file_size_limit_is_enforced(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_file_bytes=4))
        data = _zip([("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, policy)

        assert "file_too_large" in _codes(verdict, findings)

    def test_total_size_limit_is_enforced(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_total_bytes=8))
        data = _zip([("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, policy)

        assert "total_too_large" in _codes(verdict, findings)

    def test_closure_node_limit_is_enforced(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_closure_nodes=1), closure_nodes=2)
        data = _zip([("SKILL.md", FRONTMATTER.encode())])

        verdict, findings = scan_archive_bytes(data, policy)

        assert "too_many_closure_nodes" in _codes(verdict, findings)

    def test_limits_reject_out_of_range_values(self) -> None:
        with pytest.raises(ValueError):
            ScanLimits(max_files=0)
        with pytest.raises(ValueError):
            ScanPolicy(closure_nodes=0)
        with pytest.raises(ValueError):
            ScanPolicy(entrypoint="")


class TestScanEntries:
    def test_entry_path_that_normalizes_to_nothing_is_rejected(self) -> None:
        entries = [ArchiveEntry(path="./", size_bytes=0)]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "zip_slip" in {finding.code for finding in findings}
        assert verdict is ScanVerdict.FAILED

    def test_entry_path_with_a_backslash_is_rejected(self) -> None:
        entries = [ArchiveEntry(path="dir\\file", size_bytes=0)]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "zip_slip" in {finding.code for finding in findings}

    def test_frontmatter_that_is_not_utf8_is_rejected(self) -> None:
        entries = [ArchiveEntry(path="SKILL.md", size_bytes=4, content=b"\xff\xfe\x00")]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "invalid_utf8" in {finding.code for finding in findings}

    def test_hidden_path_without_content_is_not_flagged(self) -> None:
        entries = [
            ArchiveEntry(path="SKILL.md", size_bytes=1, content=FRONTMATTER.encode()),
            ArchiveEntry(path=".hidden/file", size_bytes=0),
        ]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "hidden_executable" not in {finding.code for finding in findings}
        assert verdict is ScanVerdict.PASSED

    def test_hidden_path_without_an_interpreter_header_is_not_flagged(self) -> None:
        entries = [
            ArchiveEntry(path="SKILL.md", size_bytes=1, content=FRONTMATTER.encode()),
            ArchiveEntry(path=".hidden/file", size_bytes=1, content=b"plain text"),
        ]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "hidden_executable" not in {finding.code for finding in findings}
        assert verdict is ScanVerdict.PASSED

    def test_an_unusable_entrypoint_name_skips_the_entrypoint_checks(self) -> None:
        policy = ScanPolicy(entrypoint="../SKILL.md")
        entries = [ArchiveEntry(path="SKILL.md", size_bytes=1, content=b"x")]

        verdict, findings = scan_entries(entries, policy)

        assert findings == []
        assert verdict is ScanVerdict.PASSED

    def test_zip_symlink_entries_are_read_as_link_targets(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("SKILL.md", FRONTMATTER.encode())
            link = zipfile.ZipInfo("link")
            link.external_attr = 0o120777 << 16
            archive.writestr(link, b"../../etc/passwd")

        verdict, findings = scan_archive_bytes(buffer.getvalue(), ScanPolicy())

        assert "symlink_escape" in {finding.code for finding in findings}
        assert verdict is ScanVerdict.FAILED

    def test_entry_without_content_skips_the_utf8_check(self) -> None:
        entries = [
            ArchiveEntry(path="SKILL.md", size_bytes=10),
        ]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert verdict is ScanVerdict.PASSED
        assert findings == []

    def test_entrypoint_content_is_not_read_means_no_frontmatter_verdict(self) -> None:
        entries = [
            ArchiveEntry(path="SKILL.md", size_bytes=10, content=None),
            ArchiveEntry(path="other.md", size_bytes=1, content=b"\xff"),
        ]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "invalid_utf8" in {finding.code for finding in findings}

    def test_symlink_target_is_resolved_against_the_entry_directory(self) -> None:
        entries = [
            ArchiveEntry(path="SKILL.md", size_bytes=1, content=b"x"),
            ArchiveEntry(
                path="nested/link",
                size_bytes=0,
                is_symlink=True,
                link_target="../../escape",
            ),
        ]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "symlink_escape" in {finding.code for finding in findings}
        assert verdict is ScanVerdict.FAILED

    def test_empty_symlink_target_escapes(self) -> None:
        entries = [
            ArchiveEntry(path="SKILL.md", size_bytes=1, content=b"x"),
            ArchiveEntry(path="link", size_bytes=0, is_symlink=True, link_target=""),
        ]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "symlink_escape" in {finding.code for finding in findings}

    def test_unterminated_frontmatter_is_rejected(self) -> None:
        entries = [ArchiveEntry(path="SKILL.md", size_bytes=10, content=b"---\nname: x\n")]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert "malicious_frontmatter" in {finding.code for finding in findings}

    def test_oversized_frontmatter_is_rejected(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_frontmatter_bytes=8))
        entries = [ArchiveEntry(path="SKILL.md", size_bytes=100, content=FRONTMATTER.encode())]

        verdict, findings = scan_entries(entries, policy)

        assert "malicious_frontmatter" in {finding.code for finding in findings}

    def test_frontmatter_comments_and_blank_lines_are_ignored(self) -> None:
        body = "---\n# comment\n\nname: demo\n---\nbody\n"
        entries = [ArchiveEntry(path="SKILL.md", size_bytes=10, content=body.encode())]

        verdict, findings = scan_entries(entries, ScanPolicy())

        assert verdict is ScanVerdict.PASSED
        assert findings == []

    def test_scan_archive_bytes_rejects_non_bytes(self) -> None:
        with pytest.raises(TypeError):
            scan_archive_bytes(cast(Any, "not bytes"), ScanPolicy())

    def test_scanner_never_writes_to_the_filesystem(self, tmp_path) -> None:
        before = set(tmp_path.iterdir())
        data = _zip([("../evil.txt", b"x"), ("SKILL.md", FRONTMATTER.encode())])

        scan_archive_bytes(data, ScanPolicy())

        assert set(tmp_path.iterdir()) == before

    def test_zip_directory_entries_are_ignored(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("SKILL.md", FRONTMATTER.encode())
            archive.writestr("references/", b"")

        verdict, findings = scan_archive_bytes(buffer.getvalue(), ScanPolicy())

        assert verdict is ScanVerdict.PASSED
        assert findings == []

    def test_zip_entry_beyond_the_file_size_limit_is_not_read(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_file_bytes=8))
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("SKILL.md", FRONTMATTER.encode())
            archive.writestr("big.bin", b"B" * 4096)

        verdict, findings = scan_archive_bytes(buffer.getvalue(), policy)

        assert "file_too_large" in {finding.code for finding in findings}
        assert verdict is ScanVerdict.FAILED

    def test_tar_directory_entries_are_ignored(self) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo("references")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
            payload = FRONTMATTER.encode()
            member = tarfile.TarInfo("SKILL.md")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))

        verdict, findings = scan_archive_bytes(buffer.getvalue(), ScanPolicy())

        assert verdict is ScanVerdict.PASSED
        assert findings == []

    def test_tar_entry_beyond_the_file_size_limit_is_not_read(self) -> None:
        policy = ScanPolicy(limits=ScanLimits(max_file_bytes=8))
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            payload = b"B" * 4096
            member = tarfile.TarInfo("big.bin")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))

        verdict, findings = scan_archive_bytes(buffer.getvalue(), policy)

        assert "file_too_large" in {finding.code for finding in findings}
        assert verdict is ScanVerdict.FAILED
