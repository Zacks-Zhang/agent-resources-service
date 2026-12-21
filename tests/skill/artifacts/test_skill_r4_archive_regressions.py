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
_LIMIT = L(M, S(100, M, M))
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
            info.linkname = rest[2] if info.type == HARDLINK else ""
            info.size = len(data) if info.type == REGULAR else 0
            archive.addfile(info, io.BytesIO(data) if info.size else None)
    return output.getvalue()


def _encoded(raw: bytes) -> dict[ArchiveFormat, bytes]:
    return {
        ArchiveFormat.TAR: raw,
        ArchiveFormat.TAR_BZIP2: bz2.compress(raw),
        ArchiveFormat.TAR_XZ: lzma.compress(raw, format=lzma.FORMAT_XZ),
    }


def _scan(data: bytes, fmt: ArchiveFormat, limits: ArchiveLimits = _LIMIT) -> Any:
    return scan(SUBJECT, io.BytesIO(data), archive_format=fmt, limits=limits)


def _assert_code(result: Any, code: str) -> None:
    assert tuple(finding.code for finding in result.findings) == (code,)


def _flip(data: bytes) -> bytes:
    middle = len(data) // 2
    return data[:middle] + bytes([data[middle] ^ 0xFF]) + data[middle + 1 :]


class _CountingStream(io.BytesIO):
    consumed = 0

    def read(self, size: int | None = -1) -> bytes:
        chunk = super().read(size)
        self.consumed += len(chunk)
        return chunk


def test_tar_delegation_budgets_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    real = archive_module.scan_tar_stream
    seen: list[object] = []

    def spy(subject: str, stream: Any, *, limits: ScanLimits) -> Any:
        seen.append(stream)
        return real(subject, stream, limits=limits)

    monkeypatch.setattr(archive_module, "scan_tar_stream", spy)
    safe = _encoded(
        _tar(
            [
                ("references/", b"", 0o755, DIRECTORY),
                (ENTRYPOINT, VALID_SKILL),
                ("references/guide.md", b"guide\n"),
                ("references/link.md", b"", 0o644, HARDLINK, "references/guide.md"),
            ]
        )
    )
    for archive_format, data in safe.items():
        first, second = _scan(data, archive_format), _scan(data, archive_format)
        assert first == second and first.state is ScanState.PASSED
        stream = _CountingStream(data)
        budget = len(data) // 2
        packed = L(budget, S(100, M, M))
        result = scan(SUBJECT, stream, archive_format=archive_format, limits=packed)
        _assert_code(result, scan_codes.CODE_TOTAL_TOO_LARGE)
        assert stream.consumed == budget + 1
    assert len(seen) == 3 * (len(ArchiveFormat) - 1)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(ENTRYPOINT, VALID_SKILL, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("references/guide.md", b"guide\n")
    zip_result = _scan(output.getvalue(), ArchiveFormat.ZIP)
    assert zip_result.state is ScanState.PASSED
    raw = _tar([(ENTRYPOINT, VALID_SKILL), ("later.txt", b"x" * 100)])
    for archive_format, data in _encoded(raw).items():
        if archive_format is ArchiveFormat.TAR:
            continue
        _assert_code(_scan(data, archive_format, L(M, S(1, M, M))), scan_codes.CODE_TOO_MANY_FILES)
        limit = L(M, S(100, len(VALID_SKILL), M))
        _assert_code(_scan(data, archive_format, limit), scan_codes.CODE_FILE_TOO_LARGE)
    invalid = _tar([(ENTRYPOINT, VALID_SKILL), ("broken.txt", b"\xff")])
    valid = _encoded(_tar([(ENTRYPOINT, VALID_SKILL)]))
    failures = [
        (fmt, corrupt, scan_codes.CODE_ARCHIVE_INVALID)
        for fmt in (ArchiveFormat.TAR_BZIP2, ArchiveFormat.TAR_XZ)
        for corrupt in (valid[fmt][:-1], _flip(valid[fmt]), valid[fmt] + b"trailing")
    ]
    failures += [
        (fmt, data, scan_codes.CODE_INVALID_UTF8) for fmt, data in _encoded(invalid).items()
    ]
    trailing = _encoded(_tar([(ENTRYPOINT, VALID_SKILL)]) + b"junk")
    failures += [(fmt, data, scan_codes.CODE_ARCHIVE_INVALID) for fmt, data in trailing.items()]
    escaped_raw = _tar([(ENTRYPOINT, VALID_SKILL), ("alias", b"", 0o644, HARDLINK, "../outside")])
    failures += [
        (fmt, data, scan_codes.CODE_ZIP_SLIP) for fmt, data in _encoded(escaped_raw).items()
    ]
    for fmt, data, code in failures:
        _assert_code(_scan(data, fmt), code)
