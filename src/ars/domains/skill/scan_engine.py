"""Skill 条目的纯扫描规则与判定。"""

from __future__ import annotations

from .scan_codes import (
    CODE_DUPLICATE_PATH,
    CODE_ENTRYPOINT_MISSING,
    CODE_ENTRYPOINT_SYMLINK,
    CODE_HIDDEN_EXECUTABLE,
    CODE_INVALID_UTF8,
    CODE_SYMLINK_ESCAPE,
    CODE_ZIP_SLIP,
)
from .scan_frontmatter import frontmatter_findings
from .scan_models import ScanFinding, ScanVerdict
from .scan_types import (
    _TEXT_ROLES,
    ArchiveEntry,
    ScanPolicy,
    _classify_path,
    _expansion_ratio_findings,
    _has_executable_signature,
    _is_hidden,
    _is_utf8,
    _limit_findings,
    _normalize,
    _symlink_escapes,
)


def _entry_findings(entries: list[ArchiveEntry]) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    seen: set[str] = set()
    for entry in entries:
        findings.extend(entry.extra_findings)
        normalized = _normalize(entry.path)
        if normalized is None:
            findings.append(
                ScanFinding(CODE_ZIP_SLIP, entry.path, "entry path escapes the artifact root")
            )
            continue
        if normalized in seen:
            findings.append(
                ScanFinding(CODE_DUPLICATE_PATH, normalized, "entry path appears more than once")
            )
        seen.add(normalized)
        if entry.is_symlink and _symlink_escapes(entry.link_target or "", normalized):
            findings.append(
                ScanFinding(
                    CODE_SYMLINK_ESCAPE,
                    normalized,
                    "symbolic link escapes the artifact root",
                )
            )
        role = entry.role or _classify_path(normalized)
        if role in _TEXT_ROLES:
            invalid = entry.utf8_valid is False or (
                entry.utf8_valid is None
                and entry.content is not None
                and not _is_utf8(entry.content)
            )
            if invalid:
                findings.append(
                    ScanFinding(
                        CODE_INVALID_UTF8,
                        normalized,
                        "text entry content is not valid UTF-8",
                    )
                )
    return findings


def _hidden_executable_findings(entries: list[ArchiveEntry]) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for entry in entries:
        normalized = _normalize(entry.path)
        if normalized is None or not _is_hidden(normalized):
            continue
        has_signature = entry.content is not None and _has_executable_signature(entry.content)
        if entry.executable or has_signature:
            findings.append(
                ScanFinding(
                    CODE_HIDDEN_EXECUTABLE,
                    normalized,
                    "hidden file has executable permission or a native/interpreter signature",
                )
            )
    return findings


def _entrypoint_findings(entries: list[ArchiveEntry], policy: ScanPolicy) -> list[ScanFinding]:
    entrypoint = _normalize(policy.entrypoint)
    if entrypoint is None:
        return []
    matched = next((entry for entry in entries if _normalize(entry.path) == entrypoint), None)
    if matched is None:
        return [
            ScanFinding(CODE_ENTRYPOINT_MISSING, policy.entrypoint, "entrypoint file is missing")
        ]
    if matched.is_symlink:
        return [
            ScanFinding(
                CODE_ENTRYPOINT_SYMLINK,
                entrypoint,
                "entrypoint must be a regular file, not a symbolic link",
            )
        ]
    if matched.content is None:
        return []
    limits = policy.limits
    return frontmatter_findings(
        matched.content,
        max_bytes=limits.max_frontmatter_bytes,
        max_depth=limits.max_frontmatter_depth,
        max_aliases=limits.max_frontmatter_aliases,
        entrypoint=entrypoint,
    )


def scan_entries(
    entries: list[ArchiveEntry], policy: ScanPolicy, *, archive_bytes: int = 0
) -> tuple[ScanVerdict, list[ScanFinding]]:
    """对条目元数据与有界内容执行全部扫描规则；不执行任何制品内容。"""

    findings: list[ScanFinding] = []
    findings.extend(_limit_findings(entries, policy))
    findings.extend(_expansion_ratio_findings(entries, policy, archive_bytes))
    findings.extend(_entry_findings(entries))
    findings.extend(_hidden_executable_findings(entries))
    findings.extend(_entrypoint_findings(entries, policy))
    if findings:
        return ScanVerdict.FAILED, findings
    return ScanVerdict.PASSED, findings
