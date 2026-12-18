"""zip/tar 制品的有界读取：元数据预检、流式校验与读取字节统计。"""

from __future__ import annotations

import codecs
import lzma
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, replace
from io import BytesIO
from typing import BinaryIO, cast

from .file_models import SkillFileRole
from .scan_codes import (
    CODE_ARCHIVE_INVALID,
    CODE_EXPANSION_RATIO,
    CODE_FILE_TOO_LARGE,
    CODE_SYMLINK_TARGET_TOO_LARGE,
    CODE_TOO_MANY_FILES,
    CODE_TOTAL_TOO_LARGE,
)
from .scan_engine import scan_entries
from .scan_models import ScanFinding, ScanVerdict
from .scan_tar_stream import (
    _BoundedTarStream,
    _BudgetExceeded,
    _decompressed_stream,
    _Readable,
    _ReadBudget,
)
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


@dataclass(frozen=True, slots=True)
class _ZipMember:
    info: zipfile.ZipInfo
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


def _read_prefix(handle: _Readable, count: int, budget: _ReadBudget | None) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        allowed = min(remaining, _CHUNK_BYTES, budget.remaining if budget is not None else count)
        if allowed <= 0:
            raise _BudgetExceeded("archive prefix read exceeds the hard memory budget")
        chunk = handle.read(allowed)
        if not chunk:
            break
        if budget is not None:
            budget.consume(len(chunk))
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_text(
    handle: _Readable,
    size: int,
    budget: _ReadBudget | None,
    *,
    keep: int,
) -> tuple[bytes, bool]:
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    prefix = bytearray()
    remaining = size
    valid = True
    while remaining > 0:
        allowed = min(remaining, _CHUNK_BYTES, budget.remaining if budget is not None else size)
        if allowed <= 0:
            raise _BudgetExceeded("text read exceeds the hard memory budget")
        chunk = handle.read(allowed)
        if not chunk:
            valid = False
            break
        if budget is not None:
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
    budget: _ReadBudget | None,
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
    for index, member in enumerate(members):
        try:
            handle = archive.open(member.info)
        except (
            _BudgetExceeded,
            zipfile.BadZipFile,
            OSError,
            RuntimeError,
            NotImplementedError,
            zlib.error,
            lzma.LZMAError,
        ):
            return _archive_invalid(budget.used)
        try:
            with handle:
                entries[index] = _read_entry(handle, member.entry, policy, budget)
        except (
            _BudgetExceeded,
            zipfile.BadZipFile,
            OSError,
            zlib.error,
            lzma.LZMAError,
        ):
            return _archive_invalid(budget.used)
    verdict, findings = scan_entries(entries, policy, archive_bytes=archive_bytes)
    return verdict, findings, budget.used


def _archive_invalid(read_bytes: int) -> tuple[ScanVerdict, list[ScanFinding], int]:
    finding = ScanFinding(
        CODE_ARCHIVE_INVALID, None, "archive content is corrupt or exceeds the read budget"
    )
    return ScanVerdict.FAILED, [finding], read_bytes


def _tar_entry(info: tarfile.TarInfo) -> ArchiveEntry:
    is_link = info.issym() or info.islnk()
    size = len(info.linkname.encode("utf-8", errors="surrogateescape")) if is_link else info.size
    return ArchiveEntry(
        path=info.name,
        size_bytes=size,
        is_symlink=is_link,
        link_target=info.linkname if is_link else None,
        mode=info.mode,
        executable=bool(info.mode & 0o111) and not is_link,
    )


def _tar_preflight(
    entry: ArchiveEntry,
    *,
    count: int,
    declared_total: int,
    policy: ScanPolicy,
    archive_bytes: int,
) -> list[ScanFinding]:
    limits = policy.limits
    findings: list[ScanFinding] = []
    normalized = _normalize(entry.path) or entry.path
    if count > limits.max_files:
        findings.append(
            ScanFinding(CODE_TOO_MANY_FILES, None, "artifact exceeds the file count limit")
        )
    if entry.size_bytes > limits.max_file_bytes:
        findings.append(
            ScanFinding(CODE_FILE_TOO_LARGE, normalized, "entry exceeds the single file size limit")
        )
    if declared_total > limits.max_total_bytes:
        findings.append(
            ScanFinding(CODE_TOTAL_TOO_LARGE, None, "artifact exceeds the total size limit")
        )
    if entry.is_symlink and entry.size_bytes > limits.max_symlink_target_bytes:
        findings.append(
            ScanFinding(
                CODE_SYMLINK_TARGET_TOO_LARGE,
                normalized,
                "symbolic link target exceeds the scan limit",
            )
        )
    if archive_bytes > 0 and declared_total > archive_bytes * limits.max_expansion_ratio:
        findings.append(
            ScanFinding(CODE_EXPANSION_RATIO, None, "artifact exceeds the expansion ratio limit")
        )
    return findings


def _scan_tar(
    archive: tarfile.TarFile,
    policy: ScanPolicy,
    archive_bytes: int,
    budget: _ReadBudget,
) -> tuple[ScanVerdict, list[ScanFinding], int]:
    closure_findings = _limit_findings([], policy)
    if closure_findings:
        return ScanVerdict.FAILED, closure_findings, 0
    entries: list[ArchiveEntry] = []
    count = 0
    declared_total = 0
    try:
        while (info := _next_tar_member(archive)) is not None:
            count += 1
            entry = _tar_entry(info)
            declared_total += entry.size_bytes
            preflight = _tar_preflight(
                entry,
                count=count,
                declared_total=declared_total,
                policy=policy,
                archive_bytes=archive_bytes,
            )
            if preflight:
                return ScanVerdict.FAILED, preflight, budget.used
            if info.issym() or info.islnk():
                normalized = _normalize(entry.path) or entry.path
                entrypoint = _normalize(policy.entrypoint)
                role = (
                    SkillFileRole.INSTRUCTIONS
                    if normalized == entrypoint
                    else _classify_path(normalized)
                )
                entries.append(replace(entry, role=role))
                continue
            handle = archive.extractfile(info)
            if handle is None:
                raise tarfile.TarError("regular tar member has no payload")
            entries.append(_read_entry(handle, entry, policy, None))
    except (
        _BudgetExceeded,
        tarfile.TarError,
        OSError,
        EOFError,
        zlib.error,
        lzma.LZMAError,
    ):
        return _archive_invalid(budget.used)
    verdict, findings = scan_entries(entries, policy, archive_bytes=archive_bytes)
    return verdict, findings, budget.used


def _next_tar_member(archive: tarfile.TarFile) -> tarfile.TarInfo | None:
    while True:
        info = archive.next()
        if info is None:
            return None
        if info.isdir():
            if info.size != 0:
                raise tarfile.TarError("directory member must not carry a payload")
            continue
        if not info.isfile() and not info.issym() and not info.islnk():
            raise tarfile.TarError("unsupported tar member type")
        return info


def scan_archive_bytes_with_stats(
    data: bytes, policy: ScanPolicy
) -> tuple[ScanVerdict, list[ScanFinding], int]:
    """扫描归档并返回实际读取的成员字节数，供内存上界回归验证。"""

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    budget: _ReadBudget | None = None
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(BytesIO(data)) as archive:
                return _scan_zip(archive, policy, len(data))
        budget = _ReadBudget(policy.limits.max_total_bytes)
        with (
            _BoundedTarStream(_decompressed_stream(data), budget) as stream,
            tarfile.open(
                fileobj=cast(BinaryIO, stream), mode="r:", bufsize=tarfile.BLOCKSIZE
            ) as archive,
        ):
            return _scan_tar(archive, policy, len(data), budget)
    except _BudgetExceeded:
        return _archive_invalid(budget.used if budget is not None else 0)
    except (
        zipfile.BadZipFile,
        tarfile.TarError,
        EOFError,
        OSError,
        zlib.error,
        lzma.LZMAError,
    ):
        finding = ScanFinding(CODE_ARCHIVE_INVALID, None, "archive container is invalid")
        return ScanVerdict.FAILED, [finding], budget.used if budget is not None else 0
