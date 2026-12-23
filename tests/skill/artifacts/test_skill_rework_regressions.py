from __future__ import annotations

import bz2
import io
import lzma
import struct
import tarfile
import zlib

import pytest

from ars.domains.skill import scan_codes
from ars.domains.skill.scan_archive import ArchiveFormat, ArchiveLimits, scan_archive_stream
from ars.domains.skill.scan_engine import ScanLimits
from ars.domains.skill.scan_models import ScanResult
from ars.domains.skill.scan_types import ScanState

SUBJECT = "sha256:" + "d" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
NAME = b"SKILL.md"
PLACEMENTS = ("local", "central", "both")
_ZipEntry = tuple[bytes, bytes, bytes, bytes, int]
_LIMITS = ArchiveLimits(1 << 20, ScanLimits(100, 1 << 20, 1 << 20))
_DOS_DATE = 0x21
_MADE_BY = (3 << 8) | 20


def _extra(field_id: int, payload: bytes) -> bytes:
    return struct.pack("<HH", field_id, len(payload)) + payload


_EXTENDED_TIMESTAMP = _extra(0x5455, b"\x01" + struct.pack("<I", 0x60000000))
_NTFS_TIMESTAMPS = _extra(
    0x000A,
    b"\x00" * 4 + struct.pack("<HH", 0x0001, 24) + b"\x00" * 24,
)
_UNIX_OWNER = _extra(
    0x7875,
    b"\x01\x04" + struct.pack("<I", 1000) + b"\x04" + struct.pack("<I", 1000),
)


def _unicode_path_extra(alternate: str) -> bytes:
    crc = zlib.crc32(NAME) & 0xFFFFFFFF
    payload = b"\x01" + struct.pack("<I", crc) + alternate.encode("utf-8")
    return _extra(0x7075, payload)


def _xl_external_attributes(mode: int) -> bytes:
    payload = b"\x05" + struct.pack("<H", _MADE_BY) + struct.pack("<I", mode << 16)
    return _extra(0x6C78, payload)


def _build_zip_entries(entries: tuple[_ZipEntry, ...]) -> bytes:
    local_blob = bytearray()
    central_blob = bytearray()
    offset = 0
    for name, content, local_extra, central_extra, mode in entries:
        crc = zlib.crc32(content) & 0xFFFFFFFF
        size = len(content)
        local_header = struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            20,
            0,
            0,
            0,
            _DOS_DATE,
            crc,
            size,
            size,
            len(name),
            len(local_extra),
        )
        local = local_header + name + local_extra + content
        central_header = struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            _MADE_BY,
            20,
            0,
            0,
            0,
            _DOS_DATE,
            crc,
            size,
            size,
            len(name),
            len(central_extra),
            0,
            0,
            0,
            mode << 16,
            offset,
        )
        local_blob.extend(local)
        central_blob.extend(central_header + name + central_extra)
        offset += len(local)
    central = bytes(central_blob)
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        len(entries),
        len(entries),
        len(central),
        offset,
        0,
    )
    return bytes(local_blob) + central + eocd


def _build_zip(
    local_extra: bytes = b"",
    central_extra: bytes = b"",
    *,
    mode: int = 0o100644,
) -> bytes:
    return _build_zip_entries(((NAME, VALID_SKILL, local_extra, central_extra, mode),))


def _placement(placement: str, extra: bytes) -> tuple[bytes, bytes]:
    return (
        extra if placement in ("local", "both") else b"",
        extra if placement in ("central", "both") else b"",
    )


def _scan(data: bytes, archive_format: ArchiveFormat = ArchiveFormat.ZIP) -> ScanResult:
    return scan_archive_stream(
        SUBJECT,
        io.BytesIO(data),
        archive_format=archive_format,
        limits=_LIMITS,
    )


def _assert_archive_invalid(result: ScanResult) -> None:
    assert result.state is ScanState.FAILED
    assert tuple(finding.code for finding in result.findings) == (scan_codes.CODE_ARCHIVE_INVALID,)


@pytest.mark.parametrize(
    "alternate",
    ("../escape/SKILL.md", ".hidden/run", "references/guide.md"),
)
@pytest.mark.parametrize("placement", PLACEMENTS)
def test_unicode_path_extra_never_overrides_classic_name(
    placement: str,
    alternate: str,
) -> None:
    local_extra, central_extra = _placement(placement, _unicode_path_extra(alternate))
    result = _scan(_build_zip(local_extra, central_extra))

    _assert_archive_invalid(result)


def test_conflicting_unicode_path_extras_fail_closed() -> None:
    local_extra = _unicode_path_extra("../escape/SKILL.md")
    central_extra = _unicode_path_extra(".hidden/run")

    _assert_archive_invalid(_scan(_build_zip(local_extra, central_extra)))


@pytest.mark.parametrize(
    "malformed",
    (
        b"\x01\x00",
        b"\x55\x54\x10\x00abc",
        _EXTENDED_TIMESTAMP + b"\x01\x00",
        _EXTENDED_TIMESTAMP + b"\x55\x54\x10\x00abc",
    ),
)
@pytest.mark.parametrize("placement", PLACEMENTS)
def test_truncated_extra_tables_fail_closed(placement: str, malformed: bytes) -> None:
    local_extra, central_extra = _placement(placement, malformed)

    _assert_archive_invalid(_scan(_build_zip(local_extra, central_extra)))


@pytest.mark.parametrize("placement", PLACEMENTS)
def test_zip64_extra_fails_without_classic_sentinels(placement: str) -> None:
    record = _extra(0x0001, struct.pack("<Q", len(VALID_SKILL)))
    local_extra, central_extra = _placement(placement, record)
    data = _build_zip(local_extra, central_extra)
    assert struct.unpack_from("<I", data, 18)[0] == len(VALID_SKILL)
    assert struct.unpack_from("<I", data, 22)[0] == len(VALID_SKILL)

    _assert_archive_invalid(_scan(data))


@pytest.mark.parametrize(
    ("mode", "content"),
    ((0o100755, b"plain\n"), (0o120777, b"../../outside")),
)
@pytest.mark.parametrize("placement", PLACEMENTS)
def test_xl_extra_cannot_override_hidden_type_or_mode(
    placement: str, mode: int, content: bytes
) -> None:
    local_extra, central_extra = _placement(placement, _xl_external_attributes(mode))
    hidden = (b".hidden/run", content, local_extra, central_extra, 0o100644)
    entries = ((NAME, VALID_SKILL, b"", b"", 0o100644), hidden)

    _assert_archive_invalid(_scan(_build_zip_entries(entries)))


@pytest.mark.parametrize("placement", PLACEMENTS)
def test_unknown_extra_field_fails_closed(placement: str) -> None:
    local_extra, central_extra = _placement(placement, _extra(0x1234, b"\x00"))

    _assert_archive_invalid(_scan(_build_zip(local_extra, central_extra)))


@pytest.mark.parametrize("placement", PLACEMENTS)
def test_unicode_path_extra_after_safe_record_fails_closed(placement: str) -> None:
    extra = _EXTENDED_TIMESTAMP + _unicode_path_extra("../escape/SKILL.md")
    local_extra, central_extra = _placement(placement, extra)

    _assert_archive_invalid(_scan(_build_zip(local_extra, central_extra)))


@pytest.mark.parametrize("placement", ("none", *PLACEMENTS))
def test_extended_timestamp_extra_remains_accepted(placement: str) -> None:
    if placement == "none":
        local_extra = central_extra = b""
    else:
        local_extra, central_extra = _placement(placement, _EXTENDED_TIMESTAMP)
    data = _build_zip(local_extra, central_extra)

    first = _scan(data)
    second = _scan(data)
    assert first == second
    assert first.state is ScanState.PASSED and first.findings == ()


@pytest.mark.parametrize("extra", (_NTFS_TIMESTAMPS, _UNIX_OWNER))
@pytest.mark.parametrize("placement", PLACEMENTS)
def test_standard_metadata_extras_remain_accepted(placement: str, extra: bytes) -> None:
    local_extra, central_extra = _placement(placement, extra)
    data = _build_zip(local_extra, central_extra)

    first = _scan(data)
    second = _scan(data)
    assert first == second
    assert first.state is ScanState.PASSED and first.findings == ()


def _tar_bytes() -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo("SKILL.md")
        info.mode = 0o644
        info.size = len(VALID_SKILL)
        archive.addfile(info, io.BytesIO(VALID_SKILL))
    return output.getvalue()


def test_safe_archives_are_deterministic_across_formats() -> None:
    tar = _tar_bytes()
    archives = {
        ArchiveFormat.ZIP: _build_zip(_EXTENDED_TIMESTAMP, _EXTENDED_TIMESTAMP),
        ArchiveFormat.TAR: tar,
        ArchiveFormat.TAR_BZIP2: bz2.compress(tar),
        ArchiveFormat.TAR_XZ: lzma.compress(tar, format=lzma.FORMAT_XZ),
    }
    results = []
    for archive_format, data in archives.items():
        first = _scan(data, archive_format)
        second = _scan(data, archive_format)
        assert first == second
        assert first.state is ScanState.PASSED and first.findings == ()
        results.append(first.digest)

    assert len(set(results)) == 1
