"""有界、流式且 fail-closed 的 TAR 成员扫描入口。"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import BinaryIO

from . import scan_codes
from .artifact_scope import ensure_digest
from .file_models import SkillFile, SkillFileRole, normalize_relative_path
from .scan_engine import DEFAULT_SCAN_LIMITS, ScanDocument, ScanLimits, scan_documents
from .scan_models import ScanFinding, ScanResult

__all__ = ["scan_tar_stream"]

_BLOCK = 512
_END_BLOCKS = 2
_ZERO = bytes(_BLOCK)
_DRIVE = re.compile(r"^[A-Za-z]:")
_SCRIPT_SUFFIXES = frozenset({".sh", ".bash", ".py", ".js", ".ts", ".rb", ".pl", ".ps1", ".bat"})
_KINDS = {b"0": "file", b"\0": "file", b"1": "hardlink", b"2": "symlink", b"5": "directory"}


class _Reject(Exception):
    def __init__(self, code: str, path: str | None = None) -> None:
        self.code = code
        self.path = path


class _ContentFailure(Exception):
    def __init__(self, findings: tuple[ScanFinding, ...]) -> None:
        self.findings = findings


@dataclass(frozen=True, slots=True)
class _Member:
    kind: str
    path: str
    size: int
    link: str | None
    mode: int


class _Reader:
    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self.stream = stream
        self.limit = limit
        self.total = 0

    def read_exact(self, count: int, *, eof_ok: bool = False) -> bytes | None:
        data = bytearray()
        while len(data) < count:
            request = min(_BLOCK, count - len(data))
            if self.limit - self.total < request:
                request = self.limit - self.total + 1
            try:
                chunk = self.stream.read(request)
            except Exception:
                raise _Reject(scan_codes.CODE_ARCHIVE_INVALID) from None
            if not isinstance(chunk, bytes) or len(chunk) > request:
                raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
            if not chunk:
                if eof_ok and not data:
                    return None
                raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
            self.total += len(chunk)
            if self.total > self.limit:
                raise _Reject(scan_codes.CODE_TOTAL_TOO_LARGE)
            data.extend(chunk)
        return bytes(data)


def _octal(raw: bytes) -> int:
    value = raw.rstrip(b"\0 ").lstrip(b" ")
    if not value:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    if any(byte < ord("0") or byte > ord("7") for byte in value):
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    return int(value, 8)


def _text(raw: bytes) -> str:
    value, _, tail = raw.partition(b"\0")
    if any(tail) or not value:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID) from None


def _relative(raw: str, *, directory: bool = False) -> str:
    if raw.startswith(("/", "\\")) or _DRIVE.match(raw):
        raise _Reject(scan_codes.CODE_ZIP_SLIP)
    parts = raw.split("/")
    if ".." in parts:
        raise _Reject(scan_codes.CODE_ZIP_SLIP)
    if directory and raw.endswith("/"):
        raw = raw[:-1]
    if not raw or raw.endswith("/") or any(part in {"", "."} for part in raw.split("/")):
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    try:
        return normalize_relative_path(raw)
    except ValueError:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID) from None


def _header_fields(block: bytes) -> tuple[str, int, int, str]:
    checksum = _octal(block[148:156])
    computed = sum(block[:148]) + 8 * ord(" ") + sum(block[156:])
    if checksum != computed:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    kind = _KINDS.get(block[156:157])
    if kind is None:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    magic = block[257:263]
    if magic == b"ustar\0" and block[263:265] in {b"00", b" \0"}:
        prefix = _text(block[345:500]) if block[345:500].strip(b"\0") else ""
    elif magic == b"ustar " and block[263:265] == b" \0":
        prefix = ""
    else:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    for start, end in ((100, 108), (108, 116), (116, 124), (136, 148)):
        _octal(block[start:end])
    for start in (329, 337):
        if block[start : start + 8].strip(b"\0 "):
            _octal(block[start : start + 8])
    size = _octal(block[124:136])
    mode = _octal(block[100:108])
    return kind, size, mode, prefix


def _parse(block: bytes) -> _Member:
    kind, size, mode, prefix = _header_fields(block)
    expected = {"file": 0o100000, "hardlink": 0o100000, "directory": 0o040000}.get(kind)
    if kind != "symlink" and mode & 0o170000 not in {0, expected}:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    name = _text(block[:100])
    if prefix:
        name = prefix + "/" + name
    if kind == "symlink":
        _relative(_text(block[157:257]))
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    if kind == "hardlink":
        if size:
            raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
        link = _relative(_text(block[157:257]))
    else:
        link = None
    if kind == "directory" and size:
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    return _Member(kind, _relative(name, directory=kind == "directory"), size, link, mode)


def _role(path: str, mode: int) -> SkillFileRole:
    if path == "SKILL.md":
        return SkillFileRole.INSTRUCTIONS
    first = path.split("/", 1)[0]
    suffix = "." + path.rsplit(".", 1)[1] if "." in path.rsplit("/", 1)[-1] else ""
    if mode & 0o111 or first == "scripts" or suffix.lower() in _SCRIPT_SUFFIXES:
        return SkillFileRole.SCRIPT
    if first == "references":
        return SkillFileRole.REFERENCE
    if first == "assets":
        return SkillFileRole.ASSET
    return SkillFileRole.OTHER


class _Archive:
    def __init__(self, subject_digest: str, limits: ScanLimits) -> None:
        self.subject_digest = subject_digest
        self.limits = limits
        self.logical_total = 0
        self.entrypoint_present = False
        self.seen: dict[str, str] = {}
        self.files: set[str] = set()
        self.parents: set[str] = set()
        self.regular: dict[str, bytes] = {}

    def begin(self, path: str, *, directory: bool = False) -> tuple[str, set[str]]:
        if not directory and len(self.files) >= self.limits.max_files:
            raise _Reject(scan_codes.CODE_TOO_MANY_FILES)
        key = unicodedata.normalize("NFC", path.casefold())
        previous = self.seen.get(key)
        if previous is not None:
            raise _Reject(scan_codes.CODE_DUPLICATE_PATH, min(previous, path))
        parts = path.split("/")
        ancestors = {
            unicodedata.normalize("NFC", "/".join(parts[:index]).casefold())
            for index in range(1, len(parts))
        }
        if ancestors & self.files or (not directory and key in self.parents):
            raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
        return key, ancestors

    def directory(self, path: str) -> None:
        key, ancestors = self.begin(path, directory=True)
        self.seen[key] = path
        self.parents.update(ancestors)

    def check_logical(self, size: int) -> None:
        if self.logical_total + size > self.limits.max_total_bytes:
            raise _Reject(scan_codes.CODE_TOTAL_TOO_LARGE)

    def file(self, path: str, content: bytes, mode: int, *, hardlink: bool = False) -> None:
        key, ancestors = self.begin(path)
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        file = SkillFile(path, digest, len(content), _role(path, mode))
        result = scan_documents(
            self.subject_digest,
            (ScanDocument(file, content),),
            limits=self.limits,
        )
        findings = tuple(
            finding
            for finding in result.findings
            if finding.code != scan_codes.CODE_ENTRYPOINT_MISSING
        )
        if findings:
            raise _ContentFailure(findings)
        self.logical_total += len(content)
        self.entrypoint_present = self.entrypoint_present or path == "SKILL.md"
        self.seen[key] = path
        self.files.add(key)
        self.parents.update(ancestors)
        if not hardlink:
            self.regular[path] = content


def _consume(archive: _Archive, reader: _Reader, member: _Member) -> None:
    if member.kind == "directory":
        archive.directory(member.path)
        return
    if member.kind == "hardlink":
        archive.begin(member.path)
        if member.link not in archive.regular:
            raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
        content = archive.regular[member.link]
        archive.check_logical(len(content))
        archive.file(member.path, content, member.mode, hardlink=True)
        return
    if member.size > archive.limits.max_file_bytes:
        archive.begin(member.path)
        raise _Reject(scan_codes.CODE_FILE_TOO_LARGE, member.path)
    archive.begin(member.path)
    archive.check_logical(member.size)
    content = bytearray()
    remaining = member.size
    while remaining:
        chunk = reader.read_exact(min(_BLOCK, remaining))
        assert chunk is not None
        content.extend(chunk)
        remaining -= len(chunk)
    padding = reader.read_exact((-member.size) % _BLOCK) if member.size % _BLOCK else None
    if padding is not None and any(padding):
        raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
    archive.file(member.path, bytes(content), member.mode)


def _parse_archive(reader: _Reader, subject_digest: str, limits: ScanLimits) -> None:
    archive = _Archive(subject_digest, limits)
    ended = 0
    while ended < _END_BLOCKS:
        block = reader.read_exact(_BLOCK)
        assert block is not None
        if block == _ZERO:
            ended += 1
            continue
        if ended:
            raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)
        _consume(archive, reader, _parse(block))
    while True:
        block = reader.read_exact(_BLOCK, eof_ok=True)
        if block is None:
            if not archive.entrypoint_present:
                raise _ContentFailure((ScanFinding(scan_codes.CODE_ENTRYPOINT_MISSING),))
            return
        if block != _ZERO:
            raise _Reject(scan_codes.CODE_ARCHIVE_INVALID)


def scan_tar_stream(
    subject_digest: str,
    stream: BinaryIO,
    *,
    limits: ScanLimits = DEFAULT_SCAN_LIMITS,
) -> ScanResult:
    ensure_digest(subject_digest, "subject_digest")
    if not isinstance(limits, ScanLimits):
        raise TypeError("limits must be ScanLimits")
    if not callable(getattr(stream, "read", None)):
        raise TypeError("stream must provide read")
    try:
        _parse_archive(_Reader(stream, limits.max_total_bytes), subject_digest, limits)
    except _Reject as rejected:
        return ScanResult.failed(
            subject_digest, findings=(ScanFinding(rejected.code, path=rejected.path),)
        )
    except _ContentFailure as failed:
        return ScanResult.failed(subject_digest, findings=failed.findings)
    return ScanResult.passed(subject_digest)
