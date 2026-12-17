"""zip/tar 制品的有界读取：元数据预检、流式校验与读取字节统计。"""

from __future__ import annotations

import codecs
import tarfile
import zipfile
from dataclasses import dataclass, replace
from io import BytesIO
from typing import Protocol

from .file_models import SkillFileRole
from .scan_codes import (
    CODE_ARCHIVE_INVALID,
    CODE_SYMLINK_TARGET_TOO_LARGE,
)
from .scan_engine import scan_entries
from .scan_models import ScanFinding, ScanVerdict
from .scan_types import (
    ArchiveEntry,
    ScanPolicy,
    _classify_path,
    _expansion_ratio_findings,
    _limit_findings,
    _normalize,
)

_CHUNK_BYTES = 8 * 1024
_SIGNATURE_PREFIX_BYTES = 16
_UNIX_FILE_TYPE = 0o170000
_UNIX_SYMLINK_TYPE = 0o120000


class _Readable(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class _BudgetExceeded(ValueError):
    """归档声明与实际读取不一致，硬预算已阻止继续读取。"""


@dataclass(slots=True)
class _ReadBudget:
    limit: int
    used: int = 0

    @property
    def remaining(self) -> int:
        return self.limit - self.used

    def consume(self, amount: int) -> None:
        if amount < 0 or amount > self.remaining:
            raise _BudgetExceeded("archive read exceeds the hard memory budget")
        self.used += amount


@dataclass(frozen=True, slots=True)
class _ZipMember:
    info: zipfile.ZipInfo
    entry: ArchiveEntry


@dataclass(frozen=True, slots=True)
class _TarMember:
    info: tarfile.TarInfo
    entry: ArchiveEntry


def _preflight(
    entries: list[ArchiveEntry], policy: ScanPolicy, archive_bytes: int
) -> list[ScanFinding]:
    findings = _limit_findings(entries, policy)
    findings.extend(_expansion_ratio_findings(entries, policy, archive_bytes))
    for entry in entries:
        if entry.is_symlink and entry.size_bytes > policy.limits.max_symlink_target_bytes:
            findings.append(
                ScanFinding(
                    CODE_SYMLINK_TARGET_TOO_LARGE,
                    _normalize(entry.path) or entry.path,
                    "symbolic link target exceeds the scan limit",
                )
            )
    return findings


def _read_prefix(handle: _Readable, count: int, budget: _ReadBudget) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        allowed = min(remaining, _CHUNK_BYTES, budget.remaining)
        if allowed <= 0:
            raise _BudgetExceeded("archive prefix read exceeds the hard memory budget")
        chunk = handle.read(allowed)
        if not chunk:
            break
        budget.consume(len(chunk))
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_text(
    handle: _Readable,
    size: int,
    budget: _ReadBudget,
    *,
    keep: int,
) -> tuple[bytes, bool]:
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    prefix = bytearray()
    remaining = size
    valid = True
    while remaining > 0:
        allowed = min(remaining, _CHUNK_BYTES, budget.remaining)
        if allowed <= 0:
            raise _BudgetExceeded("text read exceeds the hard memory budget")
        chunk = handle.read(allowed)
        if not chunk:
            valid = False
            break
        budget.consume(len(chunk))
        remaining -= len(chunk)
        if len(prefix) < keep:
            prefix.extend(chunk[: keep - len(prefix)])
        try:
            decoder.decode(chunk)
        except UnicodeDecodeError:
            valid = False
            break
    if remaining == 0 and valid:
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            valid = False
    return bytes(prefix), valid


def _read_entry(
    handle: _Readable,
    entry: ArchiveEntry,
    policy: ScanPolicy,
    budget: _ReadBudget,
) -> ArchiveEntry:
    normalized = _normalize(entry.path) or entry.path
    entrypoint = _normalize(policy.entrypoint)
    role = SkillFileRole.INSTRUCTIONS if normalized == entrypoint else _classify_path(normalized)
    if entry.is_symlink:
        target_bytes = _read_prefix(handle, entry.size_bytes, budget)
        try:
            target = target_bytes.decode("utf-8")
        except UnicodeDecodeError:
            target = ""
        return replace(entry, role=role, link_target=target)
    if role is SkillFileRole.INSTRUCTIONS or role in {
        SkillFileRole.SCRIPT,
        SkillFileRole.REFERENCE,
    }:
        keep = (
            policy.limits.max_frontmatter_bytes + _SIGNATURE_PREFIX_BYTES
            if normalized == entrypoint
            else _SIGNATURE_PREFIX_BYTES
        )
        content, valid = _read_text(handle, entry.size_bytes, budget, keep=keep)
        return replace(entry, role=role, content=content, utf8_valid=valid)
    if any(part.startswith(".") for part in normalized.split("/")):
        content = _read_prefix(handle, min(entry.size_bytes, _SIGNATURE_PREFIX_BYTES), budget)
        return replace(entry, role=role, content=content)
    return replace(entry, role=role)


def _zip_members(archive: zipfile.ZipFile) -> list[_ZipMember]:
    members: list[_ZipMember] = []
    for info in archive.infolist():
        if info.is_dir():
            continue
        mode = info.external_attr >> 16
        is_symlink = (mode & _UNIX_FILE_TYPE) == _UNIX_SYMLINK_TYPE
        entry = ArchiveEntry(
            path=info.filename,
            size_bytes=info.file_size,
            compressed_size_bytes=info.compress_size,
            is_symlink=is_symlink,
            mode=mode,
            executable=bool(mode & 0o111) and not is_symlink,
        )
        members.append(_ZipMember(info=info, entry=entry))
    return members


def _scan_zip(
    archive: zipfile.ZipFile, policy: ScanPolicy, archive_bytes: int
) -> tuple[ScanVerdict, list[ScanFinding], int]:
    members = _zip_members(archive)
    entries = [member.entry for member in members]
    preflight = _preflight(entries, policy, archive_bytes)
    if preflight:
        return ScanVerdict.FAILED, preflight, 0
    budget = _ReadBudget(policy.limits.max_total_bytes)
    try:
        for index, member in enumerate(members):
            with archive.open(member.info) as handle:
                entries[index] = _read_entry(handle, member.entry, policy, budget)
    except (_BudgetExceeded, zipfile.BadZipFile, OSError):
        finding = ScanFinding(
            CODE_ARCHIVE_INVALID, None, "archive content is corrupt or exceeds the read budget"
        )
        return ScanVerdict.FAILED, [finding], budget.used
    verdict, findings = scan_entries(entries, policy, archive_bytes=archive_bytes)
    return verdict, findings, budget.used


def _tar_members(archive: tarfile.TarFile) -> list[_TarMember]:
    members: list[_TarMember] = []
    for info in archive.getmembers():
        if not info.isfile() and not info.issym() and not info.islnk():
            continue
        is_link = info.issym() or info.islnk()
        size = (
            len(info.linkname.encode("utf-8", errors="surrogateescape")) if is_link else info.size
        )
        entry = ArchiveEntry(
            path=info.name,
            size_bytes=size,
            is_symlink=is_link,
            link_target=info.linkname if is_link else None,
            mode=info.mode,
            executable=bool(info.mode & 0o111) and not is_link,
        )
        members.append(_TarMember(info=info, entry=entry))
    return members


def _scan_tar(
    archive: tarfile.TarFile, policy: ScanPolicy, archive_bytes: int
) -> tuple[ScanVerdict, list[ScanFinding], int]:
    members = _tar_members(archive)
    entries = [member.entry for member in members]
    preflight = _preflight(entries, policy, archive_bytes)
    if preflight:
        return ScanVerdict.FAILED, preflight, 0
    budget = _ReadBudget(policy.limits.max_total_bytes)
    try:
        for index, member in enumerate(members):
            if member.info.issym() or member.info.islnk():
                normalized = _normalize(member.entry.path) or member.entry.path
                entrypoint = _normalize(policy.entrypoint)
                role = (
                    SkillFileRole.INSTRUCTIONS
                    if normalized == entrypoint
                    else _classify_path(normalized)
                )
                entries[index] = replace(member.entry, role=role)
                continue
            handle = archive.extractfile(member.info)
            if handle is None:
                raise tarfile.TarError("regular tar member has no payload")
            entries[index] = _read_entry(handle, member.entry, policy, budget)
    except (_BudgetExceeded, tarfile.TarError, OSError):
        finding = ScanFinding(
            CODE_ARCHIVE_INVALID, None, "archive content is corrupt or exceeds the read budget"
        )
        return ScanVerdict.FAILED, [finding], budget.used
    verdict, findings = scan_entries(entries, policy, archive_bytes=archive_bytes)
    return verdict, findings, budget.used


def scan_archive_bytes_with_stats(
    data: bytes, policy: ScanPolicy
) -> tuple[ScanVerdict, list[ScanFinding], int]:
    """扫描归档并返回实际读取的成员字节数，供内存上界回归验证。"""

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(BytesIO(data)) as archive:
                return _scan_zip(archive, policy, len(data))
        with tarfile.open(fileobj=BytesIO(data), mode="r:*") as archive:
            return _scan_tar(archive, policy, len(data))
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError):
        finding = ScanFinding(CODE_ARCHIVE_INVALID, None, "archive container is invalid")
        return ScanVerdict.FAILED, [finding], 0
