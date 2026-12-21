from __future__ import annotations

import bz2
import io
import lzma
import tarfile
import zipfile
from typing import Any

import pytest

from ars.domains.skill import scan_archive as archive_module
from ars.domains.skill import scan_codes
from ars.domains.skill.scan_archive import ArchiveFormat, ArchiveLimits, scan_archive_stream
from ars.domains.skill.scan_engine import ScanLimits
from ars.domains.skill.scan_types import ScanState

SUBJECT = "sha256:" + "b" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
ENTRYPOINT = "SKILL.md"
M = 1 << 20
scan = scan_archive_stream
L, S = ArchiveLimits, ScanLimits
REGULAR = tarfile.REGTYPE
DIRECTORY = tarfile.DIRTYPE
HARDLINK = tarfile.LNKTYPE


def _tar(entries: list[tuple[Any, ...]]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data, *rest in entries:
            info = tarfile.TarInfo(name)
            info.mode = rest[0] if rest else 0o644
            info.type = rest[1] if len(rest) > 1 else REGULAR
            if info.type == HARDLINK:
                info.linkname = rest[2]
            elif info.type == DIRECTORY:
                info.size = 0
            else:
                info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if info.size else None)
    return output.getvalue()


def _encoded(raw: bytes) -> dict[ArchiveFormat, bytes]:
    return {
        ArchiveFormat.TAR: raw,
        ArchiveFormat.TAR_BZIP2: bz2.compress(raw),
        ArchiveFormat.TAR_XZ: lzma.compress(raw, format=lzma.FORMAT_XZ),
    }


def _scan(data: bytes, fmt: ArchiveFormat, **limits: int) -> Any:
    packed = L(
        limits.get("archive", M),
        S(limits.get("files", 100), limits.get("file", M), limits.get("total", M)),
    )
    return scan(SUBJECT, io.BytesIO(data), archive_format=fmt, limits=packed)


def _codes(result: Any) -> list[str]:
    return [finding.code for finding in result.findings]


def _flip(data: bytes) -> bytes:
    middle = len(data) // 2
    return data[:middle] + bytes([data[middle] ^ 0xFF]) + data[middle + 1 :]


class _CountingStream(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.consumed = 0

    def read(self, size: int | None = -1) -> bytes:
        chunk = super().read(size)
        self.consumed += len(chunk)
        return chunk


def _safe_tar() -> bytes:
    return _tar(
        [
            ("references/", b"", 0o755, DIRECTORY),
            (ENTRYPOINT, VALID_SKILL),
            ("references/guide.md", b"guide\n"),
            ("references/link.md", b"", 0o644, HARDLINK, "references/guide.md"),
        ]
    )


def test_safe_tar_formats_are_deterministic_and_match_zip() -> None:
    digests = set()
    for archive_format, data in _encoded(_safe_tar()).items():
        first = _scan(data, archive_format)
        second = _scan(data, archive_format)
        assert first == second and first.state is ScanState.PASSED
        digests.add(first.digest)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(ENTRYPOINT, VALID_SKILL, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("references/guide.md", b"guide\n")
    zip_result = _scan(output.getvalue(), ArchiveFormat.ZIP)
    assert zip_result.state is ScanState.PASSED and digests == {zip_result.digest}


def test_tar_formats_delegate_one_bounded_stream_to_s04(monkeypatch: pytest.MonkeyPatch) -> None:
    real = archive_module.scan_tar_stream
    seen: list[object] = []

    def spy(subject: str, stream: Any, *, limits: ScanLimits) -> Any:
        seen.append(stream)
        return real(subject, stream, limits=limits)

    monkeypatch.setattr(archive_module, "scan_tar_stream", spy)
    for archive_format, data in _encoded(_safe_tar()).items():
        assert _scan(data, archive_format).state is ScanState.PASSED
    assert len(seen) == len(ArchiveFormat) - 1


def test_tar_adapters_enforce_budgets_and_fail_closed() -> None:
    for archive_format, data in _encoded(_safe_tar()).items():
        stream = _CountingStream(data)
        packed = L(len(data) - 1, S(100, M, M))
        result = scan(SUBJECT, stream, archive_format=archive_format, limits=packed)
        assert _codes(result) == [scan_codes.CODE_TOTAL_TOO_LARGE]
        assert stream.consumed == len(data)
    raw = _tar([(ENTRYPOINT, VALID_SKILL), ("later.txt", b"x" * 100)])
    for archive_format, data in _encoded(raw).items():
        if archive_format is ArchiveFormat.TAR:
            continue
        assert _codes(_scan(data, archive_format, files=1)) == [scan_codes.CODE_TOO_MANY_FILES]
        assert _codes(_scan(data, archive_format, file=len(VALID_SKILL))) == [
            scan_codes.CODE_FILE_TOO_LARGE
        ]
    invalid = _tar([(ENTRYPOINT, VALID_SKILL), ("broken.txt", b"\xff")])
    for archive_format, data in _encoded(invalid).items():
        assert _codes(_scan(data, archive_format)) == [scan_codes.CODE_INVALID_UTF8]
    valid = _encoded(_tar([(ENTRYPOINT, VALID_SKILL)]))
    for archive_format in (ArchiveFormat.TAR_BZIP2, ArchiveFormat.TAR_XZ):
        data = valid[archive_format]
        damaged = _flip(data)
        for corrupt in (data[:-1], damaged, data + b"trailing"):
            assert _codes(_scan(corrupt, archive_format)) == [scan_codes.CODE_ARCHIVE_INVALID]
    trailing = _encoded(_tar([(ENTRYPOINT, VALID_SKILL)]) + b"junk")
    for archive_format, data in trailing.items():
        assert _codes(_scan(data, archive_format)) == [scan_codes.CODE_ARCHIVE_INVALID]
    escaped_raw = _tar([(ENTRYPOINT, VALID_SKILL), ("alias", b"", 0o644, HARDLINK, "../outside")])
    for archive_format, data in _encoded(escaped_raw).items():
        assert _codes(_scan(data, archive_format)) == [scan_codes.CODE_ZIP_SLIP]
