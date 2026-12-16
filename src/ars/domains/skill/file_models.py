"""Skill 制品的文件条目模型与路径规范化。"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from enum import StrEnum

from .artifact_scope import ensure_bounded, ensure_digest, ensure_nonempty

__all__ = ["SkillFile", "SkillFileRole", "normalize_relative_path", "validate_file_set"]

_MAX_PATH_LENGTH = 1024


class SkillFileRole(StrEnum):
    """Agent Skills 渐进披露制品的角色划分。"""

    INSTRUCTIONS = "instructions"
    SCRIPT = "script"
    REFERENCE = "reference"
    ASSET = "asset"
    OTHER = "other"


def normalize_relative_path(path: str) -> str:
    """规范化制品内相对路径；拒绝绝对路径、父目录跳转与 NUL。

    规范化后的路径以 ``/`` 分隔且不含 ``.``/``..`` 段；这一步是 zip slip
    与重复路径检测的共同基础。
    """

    ensure_nonempty(path, "path")
    if len(path) > _MAX_PATH_LENGTH:
        raise ValueError("path exceeds the maximum length")
    if "\\" in path:
        raise ValueError("path must not contain a backslash")
    if path.startswith("/"):
        raise ValueError("path must be relative")
    parts: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise ValueError("path must not traverse a parent directory")
        parts.append(segment)
    if not parts:
        raise ValueError("path must name a file")
    return posixpath.join(*parts)


@dataclass(frozen=True, slots=True)
class SkillFile:
    """版本内的单个文件条目：路径、内容摘要、大小与角色。

    文件字节由 S3 按 content digest 保存；本实体只保存元数据与寻址信息。
    """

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


def validate_file_set(files: tuple[SkillFile, ...]) -> tuple[SkillFile, ...]:
    """校验文件条目集合：路径必须唯一。"""

    seen: set[str] = set()
    for entry in files:
        if entry.path in seen:
            raise ValueError(f"duplicate file path: {entry.path}")
        seen.add(entry.path)
    return files
