"""Skill 文件条目与可移植普通文件相对路径契约。

路径以 NFC 输出，拒绝目录形态、不可见/不可编码字符、别名段及跨平台保留名；
文件集合以 NFC + casefold 为规范键，等价路径不能并存。
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from .artifact_scope import ensure_bounded, ensure_digest

_MAX_PATH_LENGTH = 1024
_FORBIDDEN = frozenset('<>:"|?*\\')
_RESERVED = re.compile(
    r"(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])",
    re.IGNORECASE,
)


class SkillFileRole(StrEnum):
    INSTRUCTIONS = "instructions"
    SCRIPT = "script"
    REFERENCE = "reference"
    ASSET = "asset"
    OTHER = "other"


def _unsafe_char(char: str) -> bool:
    category = unicodedata.category(char)
    return char in _FORBIDDEN or category[0] == "C" or category in {"Zl", "Zp"}


def _canonical_segment(segment: str) -> str:
    if segment == "..":
        raise ValueError("path must not traverse a parent directory")
    if segment != segment.strip() or segment.endswith("."):
        raise ValueError("path segment has an unsafe trailing alias")
    if any(_unsafe_char(char) for char in segment):
        raise ValueError("path contains an invisible or non-portable character")
    if _RESERVED.fullmatch(segment.split(".", 1)[0].rstrip().upper()) is not None:
        raise ValueError("path contains a reserved device name")
    return segment


def normalize_relative_path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path) > _MAX_PATH_LENGTH:
        raise ValueError("path must be a bounded non-empty relative path")
    try:
        normalized = unicodedata.normalize("NFC", path)
        normalized.encode("utf-8")
    except UnicodeError:
        raise ValueError("path must contain encodable Unicode scalar values") from None
    if len(normalized) > _MAX_PATH_LENGTH:
        raise ValueError("path exceeds the canonical length limit")
    raw_parts = normalized.split("/")
    if normalized.startswith("/") or raw_parts[-1] in {"", "."}:
        raise ValueError("path must name a relative file")
    parts: list[str] = []
    for segment in raw_parts:
        if segment in {"", "."}:
            continue
        parts.append(_canonical_segment(segment))
    return "/".join(parts)


@dataclass(frozen=True, slots=True)
class SkillFile:
    path: str
    content_digest: str
    size_bytes: int
    role: SkillFileRole = SkillFileRole.REFERENCE

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", normalize_relative_path(self.path))
        ensure_digest(self.content_digest, "content_digest")
        ensure_bounded(self.size_bytes, "size_bytes", minimum=0, maximum=1 << 31)
        if not isinstance(self.role, SkillFileRole):
            raise TypeError("role must be a SkillFileRole")


def validate_file_set(files: Iterable[SkillFile]) -> tuple[SkillFile, ...]:
    entries = tuple(files)
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, SkillFile):
            raise TypeError("files must contain SkillFile entries")
        key = unicodedata.normalize("NFC", entry.path.casefold())
        if key in seen:
            raise ValueError(f"duplicate file path: {entry.path}")
        seen.add(key)
    return entries
