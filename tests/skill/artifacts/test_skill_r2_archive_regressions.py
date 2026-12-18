"""R2-F1/F4 归档边界回归：压缩 tar 先判定、ZIP 协议异常精确收敛。"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile
from typing import Any

import pytest

import ars.domains.skill.scan_archive as scan_archive_module
from ars.domains.skill import ScanLimits, ScanPolicy, ScanVerdict, scan_archive_bytes

FRONTMATTER = b"---\nname: demo\ndescription: demo skill\n---\nbody\n"
TAR_HEADER_BYTES = 512
TWO_TAR_MEMBERS_BYTES = 2_048


def _tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _compress(kind: str, payload: bytes) -> bytes:
    if kind == "gzip":
        return gzip.compress(payload, mtime=0)
    if kind == "bz2":
        return bz2.compress(payload)
    if kind == "xz":
        return lzma.compress(payload)
    raise AssertionError(kind)


def _count_decompressed_reads(monkeypatch: pytest.MonkeyPatch, kind: str) -> list[int]:
    counts: list[int] = []
    original = scan_archive_module._decompressed_stream

    class _Counted:
        def __init__(self, stream: Any) -> None:
            self._stream = stream

        def read(self, size: int = -1) -> bytes:
            data = self._stream.read(size)
            counts.append(len(data))
            return data

        def close(self) -> None:
            self._stream.close()

    def wrapped(data: bytes) -> object:
        return _Counted(original(data))

    assert kind in {"gzip", "bz2", "xz"}
    monkeypatch.setattr(scan_archive_module, "_decompressed_stream", wrapped)
    return counts


def _zip_with_payload(payload: bytes, *, compression: int = zipfile.ZIP_STORED) -> bytearray:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        archive.writestr("SKILL.md", FRONTMATTER)
        archive.writestr("payload.txt", payload)
    return bytearray(buffer.getvalue())


def _central_offset(data: bytearray, name: str) -> int:
    encoded = name.encode("utf-8")
    position = data.find(b"PK\x01\x02")
    while position >= 0:
        name_length = struct.unpack_from("<H", data, position + 28)[0]
        if data[position + 46 : position + 46 + name_length] == encoded:
            return position
        position = data.find(b"PK\x01\x02", position + 4)
    raise AssertionError(f"central entry missing: {name}")


def _payload_offset(data: bytearray, name: str) -> tuple[int, int]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.getinfo(name)
    local = info.header_offset
    name_length, extra_length = struct.unpack_from("<HH", data, local + 26)
    return local, local + 30 + name_length + extra_length


@pytest.mark.parametrize("kind", ["gzip", "bz2", "xz"])
def test_compressed_tar_rejects_oversized_first_member_before_payload(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    raw = _tar_bytes([("assets/big.bin", b"0" * (1024 * 1024))])
    data = _compress(kind, raw)
    counts = _count_decompressed_reads(monkeypatch, kind)

    verdict, findings = scan_archive_bytes(
        data,
        ScanPolicy(
            limits=ScanLimits(
                max_file_bytes=1_024,
                max_total_bytes=2 * 1024 * 1024,
                max_expansion_ratio=100,
            )
        ),
    )

    assert verdict is ScanVerdict.FAILED
    assert "file_too_large" in {finding.code for finding in findings}
    assert sum(counts) <= TAR_HEADER_BYTES, counts


@pytest.mark.parametrize("kind", ["gzip", "bz2", "xz"])
def test_compressed_tar_stops_before_oversized_second_member_payload(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    raw = _tar_bytes(
        [
            ("SKILL.md", FRONTMATTER),
            ("assets/big.bin", b"0" * (1024 * 1024)),
        ]
    )
    data = _compress(kind, raw)
    counts = _count_decompressed_reads(monkeypatch, kind)

    verdict, findings = scan_archive_bytes(
        data,
        ScanPolicy(
            limits=ScanLimits(
                max_file_bytes=1_024,
                max_total_bytes=2 * 1024 * 1024,
                max_expansion_ratio=100,
            )
        ),
    )

    assert verdict is ScanVerdict.FAILED
    assert "file_too_large" in {finding.code for finding in findings}
    assert sum(counts) <= TWO_TAR_MEMBERS_BYTES, counts


def test_compressed_tar_count_and_total_limits_stop_before_next_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _tar_bytes(
        [
            ("SKILL.md", FRONTMATTER),
            ("assets/large.bin", b"0" * 2_000),
        ]
    )
    data = _compress("gzip", raw)

    count_reads = _count_decompressed_reads(monkeypatch, "gzip")
    count_verdict, count_findings = scan_archive_bytes(
        data, ScanPolicy(limits=ScanLimits(max_files=1))
    )
    assert count_verdict is ScanVerdict.FAILED
    assert "too_many_files" in {finding.code for finding in count_findings}
    assert sum(count_reads) <= TWO_TAR_MEMBERS_BYTES

    monkeypatch.undo()
    total_reads = _count_decompressed_reads(monkeypatch, "gzip")
    total_verdict, total_findings = scan_archive_bytes(
        data,
        ScanPolicy(
            limits=ScanLimits(
                max_file_bytes=2_048,
                max_total_bytes=1_600,
                max_expansion_ratio=100,
            )
        ),
    )
    assert total_verdict is ScanVerdict.FAILED
    assert "total_too_large" in {finding.code for finding in total_findings}
    assert sum(total_reads) <= TWO_TAR_MEMBERS_BYTES


def test_tar_closure_limit_is_checked_before_member_enumeration() -> None:
    data = _tar_bytes([("SKILL.md", FRONTMATTER)])

    verdict, findings = scan_archive_bytes(
        data,
        ScanPolicy(limits=ScanLimits(max_closure_nodes=1), closure_nodes=2),
    )

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"too_many_closure_nodes"}


def test_encrypted_zip_member_is_rejected_without_exception() -> None:
    data = _zip_with_payload(b"secret")
    local, _ = _payload_offset(data, "payload.txt")
    central = _central_offset(data, "payload.txt")
    for flag_offset in (local + 6, central + 8):
        flags = struct.unpack_from("<H", data, flag_offset)[0]
        struct.pack_into("<H", data, flag_offset, flags | 0x1)

    verdict, findings = scan_archive_bytes(bytes(data), ScanPolicy())

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}


def test_unknown_zip_compression_is_rejected_without_exception() -> None:
    data = _zip_with_payload(b"payload")
    local, _ = _payload_offset(data, "payload.txt")
    central = _central_offset(data, "payload.txt")
    struct.pack_into("<H", data, local + 8, 99)
    struct.pack_into("<H", data, central + 10, 99)

    verdict, findings = scan_archive_bytes(bytes(data), ScanPolicy())

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}


def test_corrupt_deflate_zip_is_rejected_without_exception() -> None:
    data = _zip_with_payload(b"payload" * 100, compression=zipfile.ZIP_DEFLATED)
    _, payload_offset = _payload_offset(data, "payload.txt")
    data[payload_offset : payload_offset + 8] = b"\xff" * 8

    verdict, findings = scan_archive_bytes(bytes(data), ScanPolicy())

    assert verdict is ScanVerdict.FAILED
    assert {finding.code for finding in findings} == {"archive_invalid"}
