"""Skill 制品扫描规则：路径逃逸、重复路径、解压比、编码、可执行与 frontmatter。

扫描只读取字节与元数据，绝不解包到磁盘、绝不执行制品内的脚本或 hook。
每一类防护都有稳定 finding code，供发布状态机与审计事件复用。
"""

from __future__ import annotations

import posixpath
import tarfile
import zipfile
from dataclasses import dataclass
from io import BytesIO

from .artifact_scope import ensure_bounded, ensure_nonempty
from .scan_models import ScanFinding, ScanVerdict

__all__ = [
    "ScanLimits",
    "ScanPolicy",
    "scan_archive_bytes",
    "scan_entries",
]

CODE_ZIP_SLIP = "zip_slip"
CODE_SYMLINK_ESCAPE = "symlink_escape"
CODE_DUPLICATE_PATH = "duplicate_path"
CODE_EXPANSION_RATIO = "expansion_ratio"
CODE_INVALID_UTF8 = "invalid_utf8"
CODE_HIDDEN_EXECUTABLE = "hidden_executable"
CODE_MALICIOUS_FRONTMATTER = "malicious_frontmatter"
CODE_TOO_MANY_FILES = "too_many_files"
CODE_FILE_TOO_LARGE = "file_too_large"
CODE_TOTAL_TOO_LARGE = "total_too_large"
CODE_TOO_MANY_CLOSURE_NODES = "too_many_closure_nodes"
CODE_ENTRYPOINT_MISSING = "entrypoint_missing"
CODE_FRONTMATTER_MISSING = "frontmatter_missing"

_FRONTMATTER_UNSAFE_KEYS = frozenset(
    {"allowed-tools", "allowed_tools", "hooks", "install", "post_install", "pre_install"}
)
_SHEBANG = b"#!"
_UNIX_MODE_MASK = 0o170000
_UNIX_SYMLINK_MODE = 0o120000


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """扫描上限：文件数、单文件大小、总大小与闭包节点数。"""

    max_files: int = 512
    max_file_bytes: int = 4 * 1024 * 1024
    max_total_bytes: int = 32 * 1024 * 1024
    max_closure_nodes: int = 64
    max_expansion_ratio: int = 100
    max_frontmatter_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_files",
            "max_file_bytes",
            "max_total_bytes",
            "max_closure_nodes",
            "max_expansion_ratio",
            "max_frontmatter_bytes",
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
    """扫描中间态：原始路径、大小与可选内容。"""

    path: str
    size_bytes: int
    compressed_size_bytes: int | None = None
    is_symlink: bool = False
    link_target: str | None = None
    content: bytes | None = None


def _normalize(path: str) -> str | None:
    """返回归一化路径；路径逃逸或非法时返回 None。"""

    if not path or "\x00" in path or "\\" in path:
        return None
    if path.startswith("/"):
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


def _symlink_escapes(target: str, entry_path: str) -> bool:
    """符号链接目标是否逃出制品根目录。"""

    if not target:
        return True
    if target.startswith("/"):
        return True
    base = posixpath.dirname(entry_path)
    resolved = posixpath.normpath(posixpath.join(base, target))
    return resolved == ".." or resolved.startswith("../")


def _frontmatter_findings(content: bytes, policy: ScanPolicy) -> list[ScanFinding]:
    """检查 SKILL.md frontmatter：必须存在、必须是 UTF-8、不得携带越权字段。"""

    findings: list[ScanFinding] = []
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return [ScanFinding(CODE_INVALID_UTF8, policy.entrypoint, "frontmatter is not valid UTF-8")]
    if len(text.encode("utf-8")) > policy.limits.max_frontmatter_bytes:
        return [
            ScanFinding(
                CODE_MALICIOUS_FRONTMATTER, policy.entrypoint, "frontmatter exceeds the size limit"
            )
        ]
    if not text.startswith("---\n"):
        return [ScanFinding(CODE_FRONTMATTER_MISSING, policy.entrypoint, "frontmatter is missing")]
    end = text.find("\n---\n", 3)
    if end == -1:
        return [
            ScanFinding(
                CODE_MALICIOUS_FRONTMATTER, policy.entrypoint, "frontmatter is not terminated"
            )
        ]
    for line in text[4:end].splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key = stripped.split(":", 1)[0].strip().strip("'\"").lower()
        if key in _FRONTMATTER_UNSAFE_KEYS:
            findings.append(
                ScanFinding(
                    CODE_MALICIOUS_FRONTMATTER,
                    policy.entrypoint,
                    f"frontmatter declares forbidden key: {key}",
                )
            )
    return findings


def _hidden_executable_findings(entries: list[ArchiveEntry]) -> list[ScanFinding]:
    """隐藏的可执行文件（点号路径且带解释器头）视为恶意内容。"""

    findings: list[ScanFinding] = []
    for entry in entries:
        normalized = _normalize(entry.path)
        if normalized is None:
            continue
        if not any(part.startswith(".") for part in normalized.split("/")):
            continue
        if entry.content is None:
            continue
        if entry.content.startswith(_SHEBANG):
            findings.append(
                ScanFinding(
                    CODE_HIDDEN_EXECUTABLE, normalized, "hidden file carries an interpreter header"
                )
            )
    return findings


def scan_entries(
    entries: list[ArchiveEntry], policy: ScanPolicy, *, archive_bytes: int = 0
) -> tuple[ScanVerdict, list[ScanFinding]]:
    """对已读取的条目执行全部扫描规则；不执行任何制品内容。"""

    findings: list[ScanFinding] = []
    findings.extend(_limit_findings(entries, policy))
    findings.extend(_expansion_ratio_findings(entries, policy, archive_bytes))
    findings.extend(_entry_findings(entries, policy))
    findings.extend(_hidden_executable_findings(entries))
    findings.extend(_entrypoint_findings(entries, policy))

    if findings:
        return ScanVerdict.FAILED, findings
    return ScanVerdict.PASSED, findings


def _limit_findings(entries: list[ArchiveEntry], policy: ScanPolicy) -> list[ScanFinding]:
    """文件数、单文件大小、总大小与闭包节点数上限。"""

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
    """解压比防护：解压后总大小相对压缩后总大小不得超限。

    条目自带压缩大小时按条目求和；否则退回制品字节数作为压缩后总量。
    """

    uncompressed = sum(entry.size_bytes for entry in entries)
    compressed = sum(
        entry.compressed_size_bytes for entry in entries if entry.compressed_size_bytes is not None
    )
    if compressed == 0:
        compressed = archive_bytes
    if compressed <= 0 or uncompressed <= 0:
        return []
    if uncompressed // compressed <= policy.limits.max_expansion_ratio:
        return []
    return [ScanFinding(CODE_EXPANSION_RATIO, None, "artifact exceeds the expansion ratio limit")]


def _entry_findings(entries: list[ArchiveEntry], policy: ScanPolicy) -> list[ScanFinding]:
    """逐条目检查路径逃逸、重复路径、符号链接逃逸与非法编码。"""

    findings: list[ScanFinding] = []
    seen: set[str] = set()
    for entry in entries:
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
                    CODE_SYMLINK_ESCAPE, normalized, "symbolic link escapes the artifact root"
                )
            )
        if entry.content is not None and not _is_utf8(entry.content):
            findings.append(
                ScanFinding(CODE_INVALID_UTF8, normalized, "entry content is not valid UTF-8")
            )
    return findings


def _is_utf8(content: bytes) -> bool:
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _entrypoint_findings(entries: list[ArchiveEntry], policy: ScanPolicy) -> list[ScanFinding]:
    """入口文件必须存在；存在时校验其 frontmatter。"""

    entrypoint = _normalize(policy.entrypoint)
    if entrypoint is None:
        return []
    matched = next((entry for entry in entries if _normalize(entry.path) == entrypoint), None)
    if matched is None:
        return [
            ScanFinding(CODE_ENTRYPOINT_MISSING, policy.entrypoint, "entrypoint file is missing")
        ]
    if matched.content is None:
        return []
    return _frontmatter_findings(matched.content, policy)


def _zip_entries(archive: zipfile.ZipFile, limits: ScanLimits) -> list[ArchiveEntry]:
    entries: list[ArchiveEntry] = []
    for info in archive.infolist():
        if info.is_dir():
            continue
        mode = info.external_attr >> 16
        is_symlink = (mode & _UNIX_MODE_MASK) == _UNIX_SYMLINK_MODE
        content: bytes | None = None
        link_target: str | None = None
        if is_symlink:
            link_target = archive.read(info).decode("utf-8", errors="replace")
        elif info.file_size <= limits.max_file_bytes:
            content = archive.read(info)
        entries.append(
            ArchiveEntry(
                path=info.filename,
                size_bytes=info.file_size,
                compressed_size_bytes=info.compress_size,
                is_symlink=is_symlink,
                link_target=link_target,
                content=content,
            )
        )
    return entries


def _tar_entries(archive: tarfile.TarFile, limits: ScanLimits) -> list[ArchiveEntry]:
    entries: list[ArchiveEntry] = []
    for member in archive:
        if not member.isfile() and not member.issym():
            continue
        content: bytes | None = None
        link_target: str | None = None
        if member.issym():
            link_target = member.linkname
        elif member.size <= limits.max_file_bytes:
            handle = archive.extractfile(member)
            assert handle is not None  # member.isfile() guarantees a readable payload
            content = handle.read()
        entries.append(
            ArchiveEntry(
                path=member.name,
                size_bytes=member.size,
                is_symlink=member.issym(),
                link_target=link_target,
                content=content,
            )
        )
    return entries


def scan_archive_bytes(data: bytes, policy: ScanPolicy) -> tuple[ScanVerdict, list[ScanFinding]]:
    """扫描 zip 或 tar 制品字节；只读元数据与内容，绝不解包到磁盘。"""

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    limits = policy.limits
    entries: list[ArchiveEntry]
    if data[:2] == b"PK":
        with zipfile.ZipFile(BytesIO(data)) as archive:
            entries = _zip_entries(archive, limits)
    else:
        with tarfile.open(fileobj=BytesIO(data), mode="r:*") as archive:
            entries = _tar_entries(archive, limits)
    return scan_entries(entries, policy, archive_bytes=len(data))
