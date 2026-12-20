"""Skill 文件条目与可移植普通文件相对路径契约。

路径以 NFC 输出，拒绝目录形态、Unicode 15.0 Default_Ignorable_Code_Point、
不可编码字符、别名段及跨平台保留名；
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
# Unicode 15.0 DerivedCoreProperties.txt (2022-08-05), SHA-256 below.
# Source: https://www.unicode.org/Public/15.0.0/ucd/DerivedCoreProperties.txt
# File SHA-256: d367290bc0867e6b484c68370530bdd1a08b6b32404601b8c7accaf83e05628d
_DEFAULT_IGNORABLE_BYTES = bytes.fromhex(
    "0000ad0000ad00034f00034f00061c00061c00115f0011600017b40017b500180b00180d00180e001"
    "80e00180f00180f00200b00200f00202a00202e00206000206400206500206500206600206f003164"
    "00316400fe0000fe0f00feff00feff00ffa000ffa000fff000fff801bca001bca301d17301d17a0e0"
    "0000e00000e00010e00010e00020e001f0e00200e007f0e00800e00ff0e01000e01ef0e01f00e0fff"
)


def _u24(offset: int) -> int:
    return int.from_bytes(_DEFAULT_IGNORABLE_BYTES[offset : offset + 3], "big")


_DEFAULT_IGNORABLE_RANGES = tuple(
    (_u24(offset), _u24(offset + 3)) for offset in range(0, len(_DEFAULT_IGNORABLE_BYTES), 6)
)

__all__ = ["SkillFile", "SkillFileRole", "normalize_relative_path", "validate_file_set"]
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
    codepoint = ord(char)
    category = unicodedata.category(char)
    return (
        char in _FORBIDDEN
        or category[0] == "C"
        or category in {"Zl", "Zp"}
        or any(start <= codepoint <= end for start, end in _DEFAULT_IGNORABLE_RANGES)
    )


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
