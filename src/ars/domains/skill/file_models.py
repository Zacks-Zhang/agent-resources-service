"""Skill 制品文件条目、角色与相对路径规范化。"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from .artifact_scope import ensure_bounded, ensure_digest

_MAX_PATH_LENGTH = 1024
_UNSAFE_PATH_CHAR = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")

__all__ = ["SkillFile", "SkillFileRole", "normalize_relative_path", "validate_file_set"]


class SkillFileRole(StrEnum):
    INSTRUCTIONS = "instructions"
    SCRIPT = "script"
    REFERENCE = "reference"
    ASSET = "asset"
    OTHER = "other"


def normalize_relative_path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path) > _MAX_PATH_LENGTH:
        raise ValueError("path must be a bounded non-empty relative path")
    if _UNSAFE_PATH_CHAR.search(path) is not None or "\\" in path:
        raise ValueError("path contains an unsupported character")
    if path.startswith("/") or _DRIVE_PREFIX.match(path) is not None or path.endswith("/"):
        raise ValueError("path must name a relative file")
    parts: list[str] = []
    for segment in path.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            raise ValueError("path must not traverse a parent directory")
        parts.append(segment)
    if not parts:
        raise ValueError("path must name a file")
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

    def to_mapping(self) -> dict[str, object]:
        return {
            "path": self.path,
            "content_digest": self.content_digest,
            "size_bytes": self.size_bytes,
            "role": self.role.value,
        }


def validate_file_set(files: Iterable[SkillFile]) -> tuple[SkillFile, ...]:
    entries = tuple(files)
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, SkillFile):
            raise TypeError("files must contain SkillFile entries")
        if entry.path in seen:
            raise ValueError(f"duplicate file path: {entry.path}")
        seen.add(entry.path)
    return entries
