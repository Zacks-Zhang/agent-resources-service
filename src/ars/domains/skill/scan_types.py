"""Skill 扫描配置、条目中间态与纯规则辅助。"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass

from .artifact_scope import ensure_bounded, ensure_nonempty, require_instance
from .file_models import SkillFileRole
from .scan_codes import (
    CODE_EXPANSION_RATIO,
    CODE_FILE_TOO_LARGE,
    CODE_TOO_MANY_CLOSURE_NODES,
    CODE_TOO_MANY_FILES,
    CODE_TOTAL_TOO_LARGE,
)
from .scan_models import ScanFinding

_TEXT_ROLES = frozenset({SkillFileRole.INSTRUCTIONS, SkillFileRole.SCRIPT, SkillFileRole.REFERENCE})
_SCRIPT_SUFFIXES = frozenset(
    {".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".rb", ".pl", ".ps1", ".bat", ".cmd"}
)
_TEXT_SUFFIXES = frozenset({".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".csv", ".xml"})
_ASSET_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".pdf",
        ".zip",
        ".gz",
        ".wasm",
        ".bin",
    }
)
_EXECUTABLE_SIGNATURES = (
    b"#!",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
    b"MZ",
)


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """扫描上限：文件、单文件、总量、闭包、解压比与 YAML 复杂度。"""

    max_files: int = 512
    max_file_bytes: int = 4 * 1024 * 1024
    max_total_bytes: int = 32 * 1024 * 1024
    max_closure_nodes: int = 64
    max_expansion_ratio: int = 100
    max_frontmatter_bytes: int = 64 * 1024
    max_symlink_target_bytes: int = 4 * 1024
    max_frontmatter_depth: int = 32
    max_frontmatter_aliases: int = 16

    def __post_init__(self) -> None:
        for name in (
            "max_files",
            "max_file_bytes",
            "max_total_bytes",
            "max_closure_nodes",
            "max_expansion_ratio",
            "max_frontmatter_bytes",
            "max_symlink_target_bytes",
            "max_frontmatter_depth",
            "max_frontmatter_aliases",
        ):
            ensure_bounded(getattr(self, name), name, minimum=1, maximum=1 << 31)


@dataclass(frozen=True, slots=True)
class ScanPolicy:
    """一次扫描的策略：上限、入口文件名与依赖闭包节点数。"""

    limits: ScanLimits = ScanLimits()
    entrypoint: str = "SKILL.md"
    closure_nodes: int = 1

    def __post_init__(self) -> None:
        ensure_nonempty(self.entrypoint, "entrypoint")
        ensure_bounded(self.closure_nodes, "closure_nodes", minimum=1, maximum=1 << 16)


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    """扫描中间态：元数据、可选有界内容前缀与流式校验结果。"""

    path: str
    size_bytes: int
    compressed_size_bytes: int | None = None
    is_symlink: bool = False
    link_target: str | None = None
    content: bytes | None = None
    role: SkillFileRole | None = None
    mode: int | None = None
    executable: bool = False
    utf8_valid: bool | None = None
    extra_findings: tuple[ScanFinding, ...] = ()

    def __post_init__(self) -> None:
        extras = tuple(self.extra_findings)
        for finding in extras:
            require_instance(finding, ScanFinding, "extra_finding")
        object.__setattr__(self, "extra_findings", extras)
        if self.role is not None:
            require_instance(self.role, SkillFileRole, "role")


def _normalize(path: str) -> str | None:
    """返回归一化路径；路径逃逸或非法时返回 None。"""

    if not path or "\x00" in path or "\\" in path or path.startswith("/"):
        return None
    parts: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            return None
        parts.append(segment)
    if not parts:
        return None
    return posixpath.join(*parts)


def _classify_path(path: str) -> SkillFileRole:
    normalized = _normalize(path) or path
    lower = normalized.lower()
    parts = lower.split("/")
    suffix = posixpath.splitext(lower)[1]
    if normalized == "SKILL.md":
        return SkillFileRole.INSTRUCTIONS
    if parts[0] == "scripts" or suffix in _SCRIPT_SUFFIXES:
        return SkillFileRole.SCRIPT
    if parts[0] == "references" or suffix in _TEXT_SUFFIXES:
        return SkillFileRole.REFERENCE
    if parts[0] == "assets" or suffix in _ASSET_SUFFIXES:
        return SkillFileRole.ASSET
    return SkillFileRole.OTHER


def _symlink_escapes(target: str, entry_path: str) -> bool:
    if not target or target.startswith("/"):
        return True
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(entry_path), target))
    return resolved == ".." or resolved.startswith("../")


def _is_utf8(content: bytes) -> bool:
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _is_hidden(path: str) -> bool:
    return any(part.startswith(".") for part in path.split("/"))


def _has_executable_signature(content: bytes) -> bool:
    return any(content.startswith(signature) for signature in _EXECUTABLE_SIGNATURES)


def _limit_findings(entries: list[ArchiveEntry], policy: ScanPolicy) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    limits = policy.limits
    if len(entries) > limits.max_files:
        findings.append(
            ScanFinding(CODE_TOO_MANY_FILES, None, "artifact exceeds the file count limit")
        )
    if policy.closure_nodes > limits.max_closure_nodes:
        findings.append(
            ScanFinding(CODE_TOO_MANY_CLOSURE_NODES, None, "closure exceeds the node count limit")
        )
    if sum(entry.size_bytes for entry in entries) > limits.max_total_bytes:
        findings.append(
            ScanFinding(CODE_TOTAL_TOO_LARGE, None, "artifact exceeds the total size limit")
        )
    oversized = next((entry for entry in entries if entry.size_bytes > limits.max_file_bytes), None)
    if oversized is not None:
        findings.append(
            ScanFinding(
                CODE_FILE_TOO_LARGE,
                _normalize(oversized.path) or oversized.path,
                "entry exceeds the single file size limit",
            )
        )
    return findings


def _expansion_ratio_findings(
    entries: list[ArchiveEntry], policy: ScanPolicy, archive_bytes: int
) -> list[ScanFinding]:
    uncompressed = sum(entry.size_bytes for entry in entries)
    compressed = sum(
        entry.compressed_size_bytes for entry in entries if entry.compressed_size_bytes is not None
    )
    if compressed == 0:
        compressed = archive_bytes
    if compressed <= 0 or uncompressed <= 0:
        return []
    if uncompressed <= compressed * policy.limits.max_expansion_ratio:
        return []
    return [ScanFinding(CODE_EXPANSION_RATIO, None, "artifact exceeds the expansion ratio limit")]
