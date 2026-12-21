from __future__ import annotations

import io
import struct
import zipfile
import zlib
from typing import Any

from pytest_bdd import given, scenarios, then, when

from ars.domains.skill.scan_archive import ArchiveFormat, scan_archive_stream
from ars.domains.skill.scan_codes import CODE_ARCHIVE_INVALID
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/archive_scan.feature")

SUBJECT = "sha256:" + "a" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"


def _forged(codec: int) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("SKILL.md", VALID_SKILL + b"x" * 8192, compress_type=codec)
    data = bytearray(output.getvalue())
    central = data.index(b"PK\x01\x02")
    struct.pack_into("<I", data, central + 16, zlib.crc32(VALID_SKILL))
    struct.pack_into("<I", data, central + 24, len(VALID_SKILL))
    return bytes(data)


def test_r5_forged_lengths_are_not_trusted_before_green_implementation() -> None:
    for codec in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
        result = scan_archive_stream(
            SUBJECT, io.BytesIO(_forged(codec)), archive_format=ArchiveFormat.ZIP
        )
        assert result.state is ScanState.FAILED
        assert [finding.code for finding in result.findings] == [CODE_ARCHIVE_INVALID]


@given("ZIP BZIP2 and LZMA archives whose headers declare only a valid prefix")
def forged_archives(state: dict[str, Any]) -> None:
    state["forged"] = [_forged(codec) for codec in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)]


@when("each forged archive is scanned")
def scan_forged(state: dict[str, Any]) -> None:
    state["results"] = [
        scan_archive_stream(
            SUBJECT, io.BytesIO(data), archive_format=ArchiveFormat.ZIP
        )
        for data in state["forged"]
    ]


@then("both return archive_invalid without trusting the declared length")
def reject_forged(state: dict[str, Any]) -> None:
    for result in state["results"]:
        assert result.state is ScanState.FAILED
        assert [finding.code for finding in result.findings] == [CODE_ARCHIVE_INVALID]
