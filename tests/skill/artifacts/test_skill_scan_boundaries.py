"""扫描读取边界、损坏归档与 YAML 语义分支的根因回归。"""

from __future__ import annotations

import io
import tarfile
import zipfile
from typing import Any, cast

import pytest

from ars.domains.skill import (
    ScanLimits,
    ScanPolicy,
    ScanVerdict,
    scan_archive,
    scan_archive_bytes,
)
from ars.domains.skill.scan_archive import (
    _BudgetExceeded,
    _read_prefix,
    _read_text,
    _ReadBudget,
)
from ars.domains.skill.scan_rules import ArchiveEntry, scan_entries

FRONTMATTER = b"---\nname: demo\ndescription: demo skill\n---\nbody\n"


def _zip(files: list[tuple[str, bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload, mode in files:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


def _tar(files: list[tuple[str, bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload, mode in files:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = mode
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _scan_frontmatter(
    content: bytes, limits: ScanLimits | None = None
) -> tuple[ScanVerdict, set[str]]:
    entry = ArchiveEntry("SKILL.md", len(content), content=content)
    verdict, findings = scan_entries(
        [entry], ScanPolicy(limits=limits) if limits is not None else ScanPolicy()
    )
    return verdict, {finding.code for finding in findings}


class TestReadBudgetBoundaries:
    def test_budget_rejects_negative_and_over_limit_consumption(self) -> None:
        budget = _ReadBudget(2)

        budget.consume(2)
        assert budget.remaining == 0
        with pytest.raises(_BudgetExceeded):
            budget.consume(-1)
        with pytest.raises(_BudgetExceeded):
            budget.consume(1)

    def test_prefix_stops_on_exhausted_budget_and_early_eof(self) -> None:
        with pytest.raises(_BudgetExceeded):
            _read_prefix(io.BytesIO(b"abc"), 3, _ReadBudget(0))

        assert _read_prefix(io.BytesIO(b"a"), 2, _ReadBudget(2)) == b"a"

    def test_text_reader_enforces_budget_eof_prefix_and_final_utf8(self) -> None:
        with pytest.raises(_BudgetExceeded):
            _read_text(io.BytesIO(b"a"), 1, _ReadBudget(0), keep=16)

        assert _read_text(io.BytesIO(b"a"), 2, _ReadBudget(2), keep=16) == (b"a", False)

        long_payload = b"a" * 9_000
        prefix, valid = _read_text(
            io.BytesIO(long_payload),
            len(long_payload),
            _ReadBudget(len(long_payload)),
            keep=16,
        )
        assert prefix == b"a" * 16
        assert valid is True

        assert _read_text(io.BytesIO(b"\xe2\x82"), 2, _ReadBudget(2), keep=16) == (
            b"\xe2\x82",
            False,
        )

    def test_extra_findings_must_be_scan_findings(self) -> None:
        with pytest.raises(TypeError):
            ArchiveEntry(
                path="a.txt",
                size_bytes=1,
                extra_findings=(cast(Any, "not-a-finding"),),
            )


class TestArchiveFailureBoundaries:
    def test_zip_member_failure_maps_to_archive_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data = _zip([("SKILL.md", FRONTMATTER, 0o100644)])

        def fail(*args: object, **kwargs: object) -> ArchiveEntry:
            raise zipfile.BadZipFile("corrupt member")

        monkeypatch.setattr(scan_archive, "_read_entry", fail)
        verdict, findings, _ = scan_archive.scan_archive_bytes_with_stats(data, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert {finding.code for finding in findings} == {"archive_invalid"}

    def test_tar_missing_payload_maps_to_archive_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data = _tar([("SKILL.md", FRONTMATTER, 0o644)])
        monkeypatch.setattr(tarfile.TarFile, "extractfile", lambda *args: None)

        verdict, findings, _ = scan_archive.scan_archive_bytes_with_stats(data, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert {finding.code for finding in findings} == {"archive_invalid"}

    def test_invalid_archive_container_is_rejected(self) -> None:
        verdict, findings = scan_archive_bytes(b"not an archive", ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert {finding.code for finding in findings} == {"archive_invalid"}

    def test_invalid_utf8_symlink_target_fails_as_symlink_escape(self) -> None:
        data = _zip(
            [
                ("SKILL.md", FRONTMATTER, 0o100644),
                ("link", b"\xff", 0o120777),
            ]
        )

        verdict, findings = scan_archive_bytes(data, ScanPolicy())

        assert verdict is ScanVerdict.FAILED
        assert "symlink_escape" in {finding.code for finding in findings}


class TestFrontmatterBoundaries:
    def test_crlf_frontmatter_is_parsed_semantically(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\r\nname: demo\r\n---\r\nbody")

        assert verdict is ScanVerdict.PASSED
        assert codes == set()

    def test_terminated_section_over_size_limit_is_rejected(self) -> None:
        content = b"---\nname: " + b"x" * 20 + b"\n---\n"

        verdict, codes = _scan_frontmatter(content, ScanLimits(max_frontmatter_bytes=8))

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_unterminated_single_line_without_newline_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\nname: demo")

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    @pytest.mark.parametrize(
        "content",
        [
            b"---\nx: !custom value\n---\n",
            b"---\nx: !!python/object:demo {}\n---\n",
        ],
    )
    def test_non_yaml_and_python_tags_are_rejected(self, content: bytes) -> None:
        verdict, codes = _scan_frontmatter(content)

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_complex_mapping_key_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\n? [a, b]\n: value\n---\n")

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_yaml_merge_key_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\nbase: &b {name: demo}\n<<: *b\n---\n")

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_duplicate_safe_key_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\nname: a\nname: b\n---\n")

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_bounded_alias_and_sequence_are_accepted(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\nname: &n demo\ntags: [*n, a]\n---\n")

        assert verdict is ScanVerdict.PASSED
        assert codes == set()

    def test_alias_budget_is_enforced(self) -> None:
        content = b"---\nname: &n demo\ndescription: *n\nother: *n\n---\n"

        verdict, codes = _scan_frontmatter(content, ScanLimits(max_frontmatter_aliases=1))

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_depth_budget_is_enforced(self) -> None:
        verdict, codes = _scan_frontmatter(
            b"---\nname: demo\n---\n", ScanLimits(max_frontmatter_depth=1)
        )

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_non_mapping_root_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\n- a\n---\n")

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes

    def test_invalid_utf8_inside_frontmatter_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\n\xff\n---\n")

        assert verdict is ScanVerdict.FAILED
        assert "invalid_utf8" in codes

    def test_invalid_yaml_syntax_is_rejected(self) -> None:
        verdict, codes = _scan_frontmatter(b"---\nname: [\n---\n")

        assert verdict is ScanVerdict.FAILED
        assert "malicious_frontmatter" in codes
