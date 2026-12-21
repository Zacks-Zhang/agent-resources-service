"""有界、流式且 fail-closed 的归档扫描入口。"""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import stat
import struct
import unicodedata
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, BinaryIO, cast

from . import scan_codes
from .artifact_scope import ensure_digest, ensure_positive
from .file_models import SkillFile, SkillFileRole, normalize_relative_path
from .scan_engine import DEFAULT_SCAN_LIMITS, ScanDocument, ScanLimits, scan_documents
from .scan_models import ScanFinding, ScanResult
from .scan_tar_stream import scan_tar_stream

__all__ = ["ArchiveFormat", "ArchiveLimits", "DEFAULT_ARCHIVE_LIMITS", "scan_archive_stream"]

_CHUNK = 64 * 1024
_MAX_LZMA_DICTIONARY = 64 * 1024 * 1024
_STORED, _DEFLATED, _BZIP2, _ZIP_LZMA = 0, 8, 12, 14
_METHODS = frozenset({_STORED, _DEFLATED, _BZIP2, _ZIP_LZMA})
_FLAGS = 0x0806
_ZIP64_16, _ZIP64_32 = 0xFFFF, 0xFFFFFFFF
_LZMA_HEADER, _LZMA_VERSION, _LZMA_PROPS, _LZMA_PB, _LZMA_MIN_DICT = 9, 9, 5, 4, 4096
_SCRIPT_SUFFIXES = (".sh", ".bash", ".py", ".js", ".ts", ".rb", ".pl", ".ps1", ".bat")


class ArchiveFormat(StrEnum):
    ZIP = "zip"
    TAR = "tar"
    TAR_BZIP2 = "tar_bzip2"
    TAR_XZ = "tar_xz"


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    max_archive_bytes: int
    scan_limits: ScanLimits

    def __post_init__(self) -> None:
        ensure_positive(self.max_archive_bytes, "max_archive_bytes")
        if not isinstance(self.scan_limits, ScanLimits):
            raise TypeError("scan_limits must be ScanLimits")


DEFAULT_ARCHIVE_LIMITS = ArchiveLimits(64 * 1024 * 1024, DEFAULT_SCAN_LIMITS)


@dataclass(slots=True)
class _Failure(Exception):
    code: str
    path: str | None = None


@dataclass(frozen=True, slots=True)
class _Entry:
    path: str
    directory: bool
    method: int
    crc: int
    packed: int
    size: int
    mode: int


class _InputReader:
    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self.stream = stream
        self.limit = limit
        self.consumed = 0
        self.exceeded = False

    def read(self, size: int) -> bytes:
        if size <= 0 or self.exceeded:
            return b""
        request = min(size, self.limit - self.consumed + 1)
        chunk = self.stream.read(request)
        if not isinstance(chunk, bytes) or len(chunk) > request:
            raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
        self.consumed += len(chunk)
        self.exceeded = self.consumed > self.limit
        return chunk

    def read_all(self) -> bytes:
        data = bytearray()
        while chunk := self.read(_CHUNK):
            if self.exceeded:
                raise _Failure(scan_codes.CODE_TOTAL_TOO_LARGE)
            data.extend(chunk)
        return bytes(data)


class _DecodedReader:
    def __init__(self, source: _InputReader, archive_format: ArchiveFormat) -> None:
        self._source = source
        self._decoder = (
            bz2.BZ2Decompressor()
            if archive_format is ArchiveFormat.TAR_BZIP2
            else lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        )
        self._done = False

    def read(self, size: int) -> bytes:
        if size <= 0 or self._done:
            return b""
        while True:
            if self._decoder.needs_input:
                pending = self._source.read(min(_CHUNK, size))
                if not pending:
                    if self._source.exceeded:
                        return b""
                    raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
            else:
                pending = b""
            output = self._decoder.decompress(pending, size)
            if self._decoder.eof:
                if self._decoder.unused_data or self._source.read(_CHUNK):
                    raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
                self._done = True
            if output or self._done:
                return output


def _tar_scan(
    subject_digest: str,
    stream: BinaryIO,
    archive_format: ArchiveFormat,
    limits: ArchiveLimits,
) -> ScanResult:
    source = _InputReader(stream, limits.max_archive_bytes)
    decoded = cast(BinaryIO, source)
    if archive_format is not ArchiveFormat.TAR:
        decoded = cast(BinaryIO, _DecodedReader(source, archive_format))
    result = scan_tar_stream(subject_digest, decoded, limits=limits.scan_limits)
    if source.exceeded:
        finding = ScanFinding(scan_codes.CODE_TOTAL_TOO_LARGE)
        return ScanResult.failed(subject_digest, findings=(finding,))
    return result


def _zip_name(raw: bytes, flags: int, expected: str) -> tuple[str, bool]:
    try:
        value = raw.decode("utf-8" if flags & 0x800 else "cp437")
    except UnicodeDecodeError:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID) from None
    if value != expected:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    drive = len(value) > 1 and value[0].isascii() and value[0].isalpha() and value[1] == ":"
    if value.startswith(("/", "\\")) or "\\" in value or drive or ".." in value.split("/"):
        raise _Failure(scan_codes.CODE_ZIP_SLIP)
    directory = value.endswith("/")
    candidate = value[:-1] if directory else value
    try:
        return normalize_relative_path(candidate), directory
    except ValueError:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID) from None


def _directory_end(data: bytes) -> tuple[int, int, int]:
    start = max(0, len(data) - (22 + 0xFFFF))
    end = data.rfind(b"PK\x05\x06", start)
    while end >= 0 and end + 22 + struct.unpack_from("<H", data, end + 20)[0] != len(data):
        end = data.rfind(b"PK\x05\x06", start, end)
    if end < 0 or end + 22 > len(data):
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    disk, cd_disk, disk_count, total = struct.unpack_from("<HHHH", data, end + 4)
    cd_size, cd_offset = struct.unpack_from("<II", data, end + 12)
    if disk or cd_disk or disk_count != total or total == _ZIP64_16:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    if _ZIP64_32 in (cd_offset, cd_size) or cd_offset + cd_size != end:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    return total, cd_offset, end


def _located_record(info: zipfile.ZipInfo, data: bytes, cd_offset: int) -> tuple[_Entry, int, int]:
    flags, method = info.flag_bits, info.compress_type
    crc, packed, size = info.CRC, info.compress_size, info.file_size
    if flags & ~_FLAGS or method not in _METHODS or _ZIP64_32 in (packed, size, info.header_offset):
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    offset = info.header_offset
    if offset + 30 > cd_offset or data[offset : offset + 4] != b"PK\x03\x04":
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    local_flags, local_method = struct.unpack_from("<HH", data, offset + 6)
    local_crc, local_compressed, local_size = struct.unpack_from("<III", data, offset + 14)
    name_len, extra_len = struct.unpack_from("<HH", data, offset + 26)
    name_start = offset + 30
    data_start = name_start + name_len + extra_len
    data_end = data_start + packed
    if data_end > cd_offset:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    local = (local_flags, local_method, local_crc, local_compressed, local_size)
    if local != (flags, method, crc, packed, size):
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    path, directory = _zip_name(data[name_start : name_start + name_len], flags, info.filename)
    mode = info.external_attr >> 16
    kind = stat.S_IFMT(mode)
    unsafe_directory = directory and (method or crc or packed or size)
    if (
        kind not in {0, stat.S_IFREG, stat.S_IFDIR}
        or (kind == stat.S_IFDIR and not directory)
        or unsafe_directory
        or (not directory and kind == stat.S_IFDIR)
    ):
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    entry = _Entry(
        path,
        directory,
        method,
        crc,
        packed,
        size,
        mode or (0o755 if directory else 0o644),
    )
    return entry, data_start, data_end


def _zip_records(data: bytes) -> tuple[tuple[_Entry, int, int], ...]:
    _total, cd_offset, _end = _directory_end(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = tuple(archive.infolist())
        return tuple(_located_record(info, data, cd_offset) for info in infos)


def _zip_role(path: str, mode: int) -> SkillFileRole:
    if path == "SKILL.md":
        return SkillFileRole.INSTRUCTIONS
    if mode & 0o111 or path.startswith("scripts/") or path.lower().endswith(_SCRIPT_SUFFIXES):
        return SkillFileRole.SCRIPT
    return SkillFileRole.OTHER


def _lzma_decoder(raw: bytes) -> tuple[lzma.LZMADecompressor, bytes]:
    if len(raw) < _LZMA_HEADER or raw[0] != _LZMA_VERSION or raw[1] not in (4, 20):
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    if int.from_bytes(raw[2:4], "little") != _LZMA_PROPS:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    encoded = raw[4]
    lc, lp, pb = encoded % 9, (encoded // 9) % 5, encoded // 45
    dictionary = int.from_bytes(raw[5:9], "little")
    if lp > _LZMA_PB or pb > _LZMA_PB or not _LZMA_MIN_DICT <= dictionary <= _MAX_LZMA_DICTIONARY:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    decoder = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[
            {
                "id": lzma.FILTER_LZMA1,
                "dict_size": dictionary,
                "lc": lc,
                "lp": lp,
                "pb": pb,
            }
        ],
    )
    return decoder, raw[9:]


def _decode_entry(entry: _Entry, raw: bytes, limits: ArchiveLimits, total: int) -> bytes:
    allowed = min(limits.scan_limits.max_file_bytes, limits.scan_limits.max_total_bytes - total)
    content = bytearray()
    produced = 0

    def accept(chunk: bytes) -> None:
        nonlocal produced
        produced += len(chunk)
        if produced > entry.size:
            raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
        if produced > allowed:
            code = (
                scan_codes.CODE_FILE_TOO_LARGE
                if produced > limits.scan_limits.max_file_bytes
                else scan_codes.CODE_TOTAL_TOO_LARGE
            )
            raise _Failure(code, entry.path)
        content.extend(chunk)

    def limit() -> int:
        return min(_CHUNK, entry.size - produced + 1, allowed - produced + 1)

    if entry.method == _STORED:
        position = 0
        while position < len(raw):
            size = min(len(raw) - position, limit())
            accept(raw[position : position + size])
            position += size
    elif entry.method == _DEFLATED:
        _drain(zlib.decompressobj(-15), raw, limit, accept, deflate=True)
    elif entry.method == _BZIP2:
        _drain(bz2.BZ2Decompressor(), raw, limit, accept, deflate=False)
    else:
        decoder, pending = _lzma_decoder(raw)
        _drain(decoder, pending, limit, accept, deflate=False)
    if len(content) != entry.size or zlib.crc32(content) & 0xFFFFFFFF != entry.crc:
        raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
    return bytes(content)


def _drain(
    decoder: Any,
    pending: bytes,
    limit: Callable[[], int],
    accept: Callable[[bytes], None],
    *,
    deflate: bool,
) -> None:
    while True:
        chunk = decoder.decompress(pending, limit())
        pending = decoder.unconsumed_tail if deflate else b""
        accept(chunk)
        if decoder.eof:
            if pending or decoder.unused_data:
                raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
            return
        if (not pending and not chunk) if deflate else decoder.needs_input:
            raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)


def _zip_scan(subject_digest: str, stream: BinaryIO, limits: ArchiveLimits) -> ScanResult:
    data = _InputReader(stream, limits.max_archive_bytes).read_all()
    located = _zip_records(data)
    seen: dict[str, str] = {}
    files: set[str] = set()
    parents: set[str] = set()
    total = 0
    entrypoint = False
    for entry, data_start, data_end in located:
        if not entry.directory and len(files) >= limits.scan_limits.max_files:
            raise _Failure(scan_codes.CODE_TOO_MANY_FILES)
        key = unicodedata.normalize("NFC", entry.path.casefold())
        if key in seen:
            raise _Failure(scan_codes.CODE_DUPLICATE_PATH, min(seen[key], entry.path))
        parts = entry.path.split("/")
        ancestors = {
            unicodedata.normalize("NFC", "/".join(parts[:index]).casefold())
            for index in range(1, len(parts))
        }
        if ancestors & files or (not entry.directory and key in parents):
            raise _Failure(scan_codes.CODE_ARCHIVE_INVALID)
        if entry.directory:
            seen[key] = entry.path
            parents.update(ancestors)
            continue
        content = _decode_entry(entry, data[data_start:data_end], limits, total)
        file = SkillFile(
            entry.path,
            "sha256:" + hashlib.sha256(content).hexdigest(),
            len(content),
            _zip_role(entry.path, entry.mode),
        )
        result = scan_documents(
            subject_digest, (ScanDocument(file, content),), limits=limits.scan_limits
        )
        findings = tuple(f for f in result.findings if f.code != scan_codes.CODE_ENTRYPOINT_MISSING)
        if findings:
            return ScanResult.failed(subject_digest, findings=findings)
        total += len(content)
        seen[key] = entry.path
        files.add(key)
        parents.update(ancestors)
        entrypoint = entrypoint or entry.path == "SKILL.md"
    if not entrypoint:
        finding = ScanFinding(scan_codes.CODE_ENTRYPOINT_MISSING)
        return ScanResult.failed(subject_digest, findings=(finding,))
    return ScanResult.passed(subject_digest)


def scan_archive_stream(
    subject_digest: str,
    stream: BinaryIO,
    *,
    archive_format: ArchiveFormat,
    limits: ArchiveLimits = DEFAULT_ARCHIVE_LIMITS,
) -> ScanResult:
    ensure_digest(subject_digest, "subject_digest")
    if not isinstance(archive_format, ArchiveFormat):
        raise TypeError("archive_format must be ArchiveFormat")
    if not isinstance(limits, ArchiveLimits):
        raise TypeError("limits must be ArchiveLimits")
    if not callable(getattr(stream, "read", None)):
        raise TypeError("stream must provide read")
    try:
        if archive_format is ArchiveFormat.ZIP:
            return _zip_scan(subject_digest, stream, limits)
        return _tar_scan(subject_digest, stream, archive_format, limits)
    except _Failure as failure:
        finding = ScanFinding(failure.code, path=failure.path)
        return ScanResult.failed(subject_digest, findings=(finding,))
    except Exception:
        finding = ScanFinding(scan_codes.CODE_ARCHIVE_INVALID)
        return ScanResult.failed(subject_digest, findings=(finding,))
