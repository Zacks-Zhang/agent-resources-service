"""Skill 制品的内容寻址摘要：文件摘要与版本内容摘要。"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from ars.contracts.canonicalization import canonical_bytes

from .artifact_scope import thaw_json

__all__ = ["content_digest", "file_digest", "manifest_digest"]


def file_digest(content: bytes) -> str:
    """返回文件字节的 sha256 摘要（``sha256:<hex>``）。"""

    if not isinstance(content, bytes):
        raise TypeError("content must be bytes")
    return "sha256:" + hashlib.sha256(content).hexdigest()


def manifest_digest(manifest: Mapping[str, object]) -> str:
    """返回 manifest 的规范摘要；键序与 JSON 规范化无关。"""

    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be a mapping")
    return "sha256:" + hashlib.sha256(canonical_bytes(thaw_json(manifest))).hexdigest()


def content_digest(*, manifest: Mapping[str, object], files: Sequence[Mapping[str, object]]) -> str:
    """返回版本内容摘要：manifest 与文件清单（按 path 排序）的规范摘要。"""

    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be a mapping")
    entries = []
    for entry in files:
        if not isinstance(entry, Mapping):
            raise TypeError("file entry must be a mapping")
        entries.append(
            {
                "path": entry["path"],
                "digest": entry["digest"],
                "size_bytes": entry["size_bytes"],
            }
        )
    entries.sort(key=lambda item: str(item["path"]))
    payload = {"manifest": thaw_json(manifest), "files": entries}
    return "sha256:" + hashlib.sha256(canonical_bytes(payload)).hexdigest()
