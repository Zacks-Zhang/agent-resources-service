from __future__ import annotations

import base64
import hashlib
import io
import struct
import tracemalloc
import zipfile
import zlib
from typing import Any, BinaryIO, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import scan_codes
from ars.domains.skill.scan_archive import ArchiveFormat, ArchiveLimits, scan_archive_stream
from ars.domains.skill.scan_engine import ScanLimits
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/archive_scan.feature")

SUBJECT = "sha256:" + "a" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
ENTRYPOINT = "SKILL.md"
ZIP = ArchiveFormat.ZIP
scan = scan_archive_stream
INVALID = scan_codes.CODE_ARCHIVE_INVALID
FAILED = ScanState.FAILED
PASSED = ScanState.PASSED
TOO_MANY = scan_codes.CODE_TOO_MANY_FILES
_CODECS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)
_FIELDS = {
    "crc": ("<I", 14, 16),
    "compressed": ("<I", 18, 20),
    "size": ("<I", 22, 24),
    "flags": ("<H", 6, 8),
    "method": ("<H", 8, 10),
}


def _limits(*, archive=1 << 20, files=100, file=1 << 20, total=1 << 20):
    return ArchiveLimits(archive, ScanLimits(files, file, total))


def _zip(entries: list[tuple[Any, ...]], codec: int = zipfile.ZIP_STORED) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data, *rest in entries:
            mode = rest[0] if rest else (0o040755 if name.endswith("/") else 0o100644)
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system, info.external_attr = 3, mode << 16
            info.compress_type = zipfile.ZIP_STORED if name.endswith("/") else codec
            archive.writestr(info, data)
    return output.getvalue()


def _patch(data: bytes, **values: int) -> bytes:
    changed = bytearray(data)
    central = changed.index(b"PK\x01\x02")
    for name, value in values.items():
        fmt, local, offset = _FIELDS[name]
        struct.pack_into(fmt, changed, local, value)
        struct.pack_into(fmt, changed, central + offset, value)
    return bytes(changed)


def _at(data: bytes, offset: int, replacement: bytes) -> bytes:
    return data[:offset] + replacement + data[offset + len(replacement) :]


def _edit_payload(data: bytes, edit: Any) -> bytes:
    changed = bytearray(data)
    name_len, extra_len = struct.unpack_from("<HH", changed, 26)
    compressed = struct.unpack_from("<I", changed, 18)[0]
    start = 30 + name_len + extra_len
    payload = edit(bytes(changed[start : start + compressed]))
    changed[start : start + compressed] = payload
    central, delta = changed.index(b"PK\x01\x02"), len(payload) - compressed
    struct.pack_into("<I", changed, 18, len(payload))
    struct.pack_into("<I", changed, central + 20, len(payload))
    eocd = changed.rindex(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", changed, eocd + 16)[0]
    struct.pack_into("<I", changed, eocd + 16, cd_offset + delta)
    return bytes(changed)


def _scan(data: bytes, **limits: int) -> Any:
    return scan(SUBJECT, io.BytesIO(data), archive_format=ZIP, limits=_limits(**limits))


def _scan_payload(data: bytes, content: bytes) -> Any:
    size = len(content) + 1
    return _scan(data, archive=len(data) + 1, files=1, file=size, total=size)


def _assert_failed(result: Any, code: str) -> Any:
    assert result.state is FAILED and tuple(item.code for item in result.findings) == (code,)
    return result


def _failed(data: bytes, code: str, **limits: int) -> Any:
    return _assert_failed(_scan(data, **limits), code)


def _raises(error: type[Exception], call: Any) -> None:
    with pytest.raises(error):
        call()


_STATE: dict[str, Any] = {}


class _CountingStream(io.BytesIO):
    consumed = 0

    def read(self, size: int | None = -1) -> bytes:
        chunk = super().read(size)
        self.consumed += len(chunk)
        return chunk


class _FeedCounter:
    instances: list[_FeedCounter] = []

    def __init__(self, decoder: Any) -> None:
        self.decoder, self.fed, self.maximum = decoder, 0, 0
        self.instances.append(self)

    def decompress(self, data: bytes, max_length: int) -> bytes:
        self.fed += len(data)
        self.maximum = max(self.maximum, len(data))
        return self.decoder.decompress(data, max_length)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.decoder, name)


@given("ZIP BZIP2 and LZMA archives whose headers declare only a valid prefix")
def forged_archives() -> None:
    full = VALID_SKILL + b"x" * 8192
    _STATE["forged"] = [
        _patch(
            _zip([(ENTRYPOINT, full)], codec), crc=zlib.crc32(VALID_SKILL), size=len(VALID_SKILL)
        )
        for codec in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)
    ]


@when("each forged archive is scanned")
def scan_forged() -> None:
    _STATE["results"] = [_scan(data) for data in _STATE["forged"]]


@then("both return archive_invalid without trusting the declared length")
def reject_forged() -> None:
    assert all(_assert_failed(result, INVALID) for result in _STATE["results"])


def test_zip_codecs_headers_paths_and_content_rules() -> None:
    entries = [("references/", b""), (ENTRYPOINT, VALID_SKILL), ("scripts/run.sh", b"echo safe\n")]
    for codec in _CODECS:
        data = _zip(entries, codec)
        first, second = _scan(data, files=5), _scan(data, files=5)
        assert first == second and first.state is PASSED
    stored = _zip([(ENTRYPOINT, VALID_SKILL)])
    deflated = _zip([(ENTRYPOINT, VALID_SKILL)], zipfile.ZIP_DEFLATED)
    bzip2 = _zip([(ENTRYPOINT, VALID_SKILL)], zipfile.ZIP_BZIP2)
    lzma = _zip([(ENTRYPOINT, VALID_SKILL)], zipfile.ZIP_LZMA)
    eocd = stored.rindex(b"PK\x05\x06")
    packed = struct.unpack_from("<I", stored, 18)[0]
    invalid_name = _patch(stored, flags=0x800)
    invalid_name = _at(
        _at(invalid_name, 30, b"\xff" * 8), invalid_name.index(b"PK\x01\x02") + 46, b"\xff" * 8
    )
    corrupt = [
        _edit_payload(item, lambda p: bytes([p[0] ^ 255]) + p[1:])
        for item in (deflated, bzip2, lzma)
    ]
    truncated = [_edit_payload(item, lambda p: p[:-1]) for item in (deflated, bzip2, lzma)]
    cases = [_patch(stored, size=len(VALID_SKILL) + 99), _patch(stored, crc=0)]
    cases += [_patch(stored, size=0xFFFFFFFF)]
    cases += [stored[:-5], stored + b"tail", _patch(stored, flags=1)]
    cases += [_patch(stored, method=99), _patch(stored, compressed=packed + 1)]
    cases += [_at(stored, eocd + 4, b"\x01\x00"), _at(stored, eocd + 16, b"\0\0\0\0")]
    cases += [_at(stored, 0, b"BAD!"), _at(stored, stored.index(b"PK\x01\x02"), b"BAD!")]
    cases += [_at(stored, 30, b"X"), _at(stored, 6, b"\x00\x08"), invalid_name]
    cases += [_edit_payload(bzip2, lambda p: b""), _edit_payload(bzip2, lambda p: p + b"tail")]
    cases += [
        _edit_payload(lzma, lambda p: p[:2] + b"\x04\x00" + p[4:]),
        _edit_payload(lzma, lambda p: p[:5] + b"\0" * 4 + p[9:]),
        *corrupt,
        *truncated,
        b"not a zip",
    ]
    for data in cases:
        _assert_failed(_scan(data), INVALID)
    for name in ("../escape", "/absolute", "C:/drive", "dir\\escape"):
        _failed(_zip([(ENTRYPOINT, VALID_SKILL), (name, b"x")]), scan_codes.CODE_ZIP_SLIP)
    _failed(_zip([(ENTRYPOINT, VALID_SKILL), ("CON.txt", b"x")]), INVALID)
    for mode in (0o120777, 0o010644):
        _failed(_zip([(ENTRYPOINT, VALID_SKILL), ("special", b"target", mode)]), INVALID)
    duplicate = [(ENTRYPOINT, VALID_SKILL), ("Readme.md", b"x"), ("readme.md", b"y")]
    conflict = [(ENTRYPOINT, VALID_SKILL), ("parent", b"x"), ("parent/child", b"y")]
    _failed(_zip(duplicate), scan_codes.CODE_DUPLICATE_PATH)
    _failed(_zip(conflict), INVALID)
    _failed(_zip([("notes.txt", b"notes")]), scan_codes.CODE_ENTRYPOINT_MISSING)
    for codec in _CODECS:
        broken = [(ENTRYPOINT, VALID_SKILL), ("broken.txt", b"\xff")]
        _failed(_zip(broken, codec), "invalid_utf8")
        hidden = [(ENTRYPOINT, VALID_SKILL), (".hidden/tool", b"plain", 0o100755)]
        _failed(_zip(hidden, codec), scan_codes.CODE_HIDDEN_EXECUTABLE)
        malicious = [(ENTRYPOINT, b"---\nname: &anchor demo\n---\n")]
        _failed(_zip(malicious, codec), scan_codes.CODE_MALICIOUS_FRONTMATTER)
        missing = [(ENTRYPOINT, b"# no frontmatter\n")]
        _failed(_zip(missing, codec), scan_codes.CODE_FRONTMATTER_MISSING)


def test_zip_budgets_and_metadata() -> None:
    valid = _zip([(ENTRYPOINT, VALID_SKILL), ("later.txt", b"x" * 100)])
    stream = _CountingStream(valid)
    result = scan(SUBJECT, stream, archive_format=ZIP, limits=_limits(archive=len(valid) - 1))
    _assert_failed(result, scan_codes.CODE_TOTAL_TOO_LARGE)
    assert stream.consumed == len(valid)
    _failed(valid, scan_codes.CODE_FILE_TOO_LARGE, file=len(VALID_SKILL))
    _failed(valid, scan_codes.CODE_TOTAL_TOO_LARGE, total=len(VALID_SKILL) + 10)
    _failed(valid, TOO_MANY, files=1)
    eocd = valid.rindex(b"PK\x05\x06")
    declared_one = _at(_at(valid, eocd + 8, b"\x01\x00"), eocd + 10, b"\x01\x00")
    _failed(declared_one, INVALID)
    _failed(declared_one, TOO_MANY, files=1)
    repeated = [(ENTRYPOINT, VALID_SKILL), ("first.txt", b"\xff"), ("second.txt", b"\xff")]
    result = _failed(_zip(repeated), scan_codes.CODE_INVALID_UTF8)
    assert result.findings[0].path == "first.txt"
    data = _zip([(f"d{index}/", b"") for index in range(4096)] + [(ENTRYPOINT, VALID_SKILL)])
    tracemalloc.start()
    result = _scan(data, archive=len(data) + 1, files=1)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    _assert_failed(result, TOO_MANY)
    assert peak < len(data) * 3
    corrupt = bytearray(_zip([("a/", b""), ("b/", b""), (ENTRYPOINT, VALID_SKILL)]))
    first = corrupt.index(b"PK\x01\x02")
    second = corrupt.index(b"PK\x01\x02", first + 4)
    corrupt[second : second + 4] = b"BAD!"
    _failed(bytes(corrupt), TOO_MANY, archive=len(corrupt) + 1, files=1)
    eocd = corrupt.rindex(b"PK\x05\x06")
    corrupt[eocd + 8 : eocd + 12] = b"\x01\x00\x01\x00"
    _failed(bytes(corrupt), TOO_MANY, files=1)


def test_deflate_input_chunks_growth_and_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    original = zlib.decompressobj
    costs: list[tuple[int, int, int]] = []
    monkeypatch.setattr(zlib, "decompressobj", lambda *args: _FeedCounter(original(*args)))
    for size in (1 << 20, 2 << 20):
        random = hashlib.shake_256(size.to_bytes(4, "little")).digest(size * 3 // 4)
        content = VALID_SKILL + base64.b64encode(random)
        data = _zip([(ENTRYPOINT, content)], zipfile.ZIP_DEFLATED)
        _FeedCounter.instances.clear()
        result = _scan_payload(data, content)
        assert result.state is PASSED
        counter = _FeedCounter.instances[0]
        costs.append((len(data), counter.fed, counter.maximum))
    assert max(maximum for _, _, maximum in costs) <= 64 * 1024
    assert all(fed <= compressed * 2 for compressed, fed, _ in costs)
    assert costs[1][1] <= costs[0][1] * 2.2
    bzip2 = _zip([(ENTRYPOINT, content)], zipfile.ZIP_BZIP2)
    result = _scan_payload(bzip2, content)
    assert result.state is PASSED
    bad = cast(Any, object())
    _raises(ValueError, lambda: ArchiveLimits(0, ScanLimits(1, 1, 1)))
    _raises(TypeError, lambda: ArchiveLimits(1, bad))
    stream = _CountingStream(b"unused")
    _raises(ValueError, lambda: scan("bad", stream, archive_format=ZIP))
    _raises(TypeError, lambda: scan(SUBJECT, stream, archive_format=cast(Any, "zip")))
    _raises(TypeError, lambda: scan(SUBJECT, stream, archive_format=ZIP, limits=bad))
    _raises(TypeError, lambda: scan(SUBJECT, cast(BinaryIO, bad), archive_format=ZIP))
    result = scan(SUBJECT, cast(BinaryIO, io.StringIO("text")), archive_format=ZIP)
    _assert_failed(result, INVALID)
