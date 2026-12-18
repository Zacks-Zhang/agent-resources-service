"""R4-P1-1：压缩 tar 的元数据、跳过区与未知成员共享同一解压硬预算。"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
from typing import Any

import pytest

import ars.domains.skill.scan_archive as scan_archive_module
from ars.domains.skill import ScanPolicy, ScanVerdict, scan_archive_bytes

FRONTMATTER = b"---\nname: demo\ndescription: metadata budget skill\n---\n"
ABOVE_DEFAULT_BUDGET = 64 * 1024 * 1024
METADATA_TYPES = {
    "pax": tarfile.XHDTYPE,
    "gnu_longname": tarfile.GNUTYPE_LONGNAME,
    "gnu_longlink": tarfile.GNUTYPE_LONGLINK,
    "global_pax": tarfile.XGLTYPE,
    "solaris_pax": tarfile.SOLARIS_XHDTYPE,
    "unknown": b"Z",
}


def _compress(kind: str, raw: bytes) -> bytes:
    if kind == "gzip":
        return gzip.compress(raw, compresslevel=9, mtime=0)
    if kind == "bz2":
        return bz2.compress(raw)
    if kind == "xz":
        return lzma.compress(raw)
    raise AssertionError(kind)


def _valid_skill_tar() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("SKILL.md")
        info.size = len(FRONTMATTER)
        archive.addfile(info, io.BytesIO(FRONTMATTER))
    return buffer.getvalue()


def _oversized_metadata_tar(member_type: bytes) -> bytes:
    metadata = tarfile.TarInfo("oversized-metadata")
    metadata.type = member_type
    metadata.size = ABOVE_DEFAULT_BUDGET
    return (
        metadata.tobuf(format=tarfile.USTAR_FORMAT)
        + b"\0" * ABOVE_DEFAULT_BUDGET
        + _valid_skill_tar()
    )


@pytest.mark.parametrize("codec", ["gzip", "bz2", "xz"])
@pytest.mark.parametrize("metadata_kind", sorted(METADATA_TYPES))
def test_compressed_tar_metadata_and_unknown_members_never_exceed_the_hard_budget(
    monkeypatch: pytest.MonkeyPatch, metadata_kind: str, codec: str
) -> None:
    archive = _compress(codec, _oversized_metadata_tar(METADATA_TYPES[metadata_kind]))
    observed: list[int] = []
    original = scan_archive_module._decompressed_stream

    class _Counted:
        def __init__(self, stream: Any) -> None:
            self._stream = stream

        def read(self, size: int = -1) -> bytes:
            data = self._stream.read(size)
            observed.append(len(data))
            return data

        def close(self) -> None:
            self._stream.close()

    monkeypatch.setattr(
        scan_archive_module,
        "_decompressed_stream",
        lambda data: _Counted(original(data)),
    )
    policy = ScanPolicy()

    verdict, findings, reported = scan_archive_module.scan_archive_bytes_with_stats(archive, policy)

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}
    assert 0 < sum(observed) <= policy.limits.max_total_bytes
    assert reported <= policy.limits.max_total_bytes


@pytest.mark.parametrize("archive_format", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT])
def test_benign_long_metadata_from_supported_tar_formats_is_still_scanned(
    archive_format: int,
) -> None:
    buffer = io.BytesIO()
    long_path = "references/" + "a" * 180 + ".md"
    content = b"reference\n"
    with tarfile.open(fileobj=buffer, mode="w", format=archive_format) as archive:
        skill = tarfile.TarInfo("SKILL.md")
        skill.size = len(FRONTMATTER)
        archive.addfile(skill, io.BytesIO(FRONTMATTER))
        reference = tarfile.TarInfo(long_path)
        reference.size = len(content)
        archive.addfile(reference, io.BytesIO(content))

    verdict, findings = scan_archive_bytes(buffer.getvalue(), ScanPolicy())

    assert verdict is ScanVerdict.PASSED
    assert findings == []


def test_directory_member_with_a_payload_is_rejected() -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("references")
        info.type = tarfile.DIRTYPE
        payload = b"hidden directory payload"
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))

    verdict, findings = scan_archive_bytes(buffer.getvalue(), ScanPolicy())

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}
