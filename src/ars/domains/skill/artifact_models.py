"""Skill 域根实体：Skill、SkillVersion、SkillSource、SkillFile。

这些实体只描述「根制品」层：不可变版本、内容寻址文件与来源绑定。
发布状态机（draft → resolving → scanning → verified → published → deprecated）
属于 release 层，见 release_models.py。撤销不是实体状态字段，见 release_models.py 的
RevocationIndexReference。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from ars.contracts.canonicalization import canonical_bytes

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_bounded,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_nonempty,
    ensure_positive,
    ensure_text,
    require_instance,
    thaw_json,
)
from .file_models import SkillFile, validate_file_set
from .scan_models import ScanVerdict

__all__ = ["Skill", "SkillSource", "SkillVersion", "SkillVisibility"]

_MAX_NAME = 255
_MAX_TAGS = 64
_MAX_TAG_LENGTH = 64
_MAX_MANIFEST_BYTES = 64 * 1024
_MAX_ENTRIES = 256
_MAX_EDGES = 512


class SkillVisibility(StrEnum):
    """Skill 可见性；跨 caller 读取始终由 CallerScope/RLS 约束。"""

    PRIVATE = "private"
    TENANT = "tenant"
    PUBLIC = "public"


@dataclass(frozen=True, slots=True)
class Skill:
    """Skill 根实体：caller、名称、标签与可见性。"""

    caller: CallerScope
    skill_id: str
    name: str
    tags: tuple[str, ...] = ()
    visibility: SkillVisibility = SkillVisibility.PRIVATE
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_text(self.name, "name", limit=_MAX_NAME)
        tags = tuple(self.tags)
        ensure_bounded(len(tags), "tags", minimum=0, maximum=_MAX_TAGS)
        for tag in tags:
            ensure_text(tag, "tag", limit=_MAX_TAG_LENGTH)
        object.__setattr__(self, "tags", tags)
        require_instance(self.visibility, SkillVisibility, "visibility")
        if self.created_at is not None:
            ensure_aware(self.created_at, "created_at")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.skill_id)


@dataclass(frozen=True, slots=True)
class SkillSource:
    """Skill 来源绑定：caller 级可信来源描述与 allowlist。

    来源可以是 ARS 默认 registry、外部 Git provider 或外部 Skills API；
    禁用来源只阻止新的解析与同步，已发布版本不受影响。
    """

    caller: CallerScope
    source_id: str
    kind: str
    namespace: str
    allowlist: tuple[str, ...] = ()
    enabled: bool = True
    revision: int = 1
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.source_id, "source_id")
        ensure_identifier(self.kind, "kind")
        ensure_nonempty(self.namespace, "namespace")
        allowlist = tuple(self.allowlist)
        ensure_bounded(len(allowlist), "allowlist", minimum=0, maximum=_MAX_ENTRIES)
        for entry in allowlist:
            ensure_nonempty(entry, "allowlist entry")
        object.__setattr__(self, "allowlist", allowlist)
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a boolean")
        ensure_positive(self.revision, "revision")
        if self.created_at is not None:
            ensure_aware(self.created_at, "created_at")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.source_id)


@dataclass(frozen=True, slots=True)
class SkillVersion:
    """不可变 Skill 版本：格式版本、manifest、entrypoint、content digest、
    source revision 与扫描状态。

    写入后不可修改：SkillVersionStore 只接受 insert，重复写入同 content digest
    视为幂等重放，内容不同则拒绝。
    """

    caller: CallerScope
    version_id: str
    skill_id: str
    format_version: str
    manifest: Mapping[str, Any]
    entrypoint: str
    content_digest: str
    source_revision: str
    scan_status: ScanVerdict
    source_id: str | None = None
    files: tuple[SkillFile, ...] = field(default_factory=tuple)
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.version_id, "version_id")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.format_version, "format_version")
        manifest = ensure_json_object(self.manifest, "manifest")
        if len(canonical_bytes(thaw_json(manifest))) > _MAX_MANIFEST_BYTES:
            raise ValueError("manifest exceeds the maximum size")
        object.__setattr__(self, "manifest", manifest)
        ensure_nonempty(self.entrypoint, "entrypoint")
        ensure_digest(self.content_digest, "content_digest")
        ensure_nonempty(self.source_revision, "source_revision")
        require_instance(self.scan_status, ScanVerdict, "scan_status")
        if self.source_id is not None:
            ensure_identifier(self.source_id, "source_id")
        files = validate_file_set(tuple(self.files))
        ensure_bounded(len(files), "files", minimum=0, maximum=_MAX_ENTRIES)
        object.__setattr__(self, "files", files)
        if self.created_at is not None:
            ensure_aware(self.created_at, "created_at")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.version_id)

    def to_mapping(self) -> dict[str, object]:
        return {
            "version_id": self.version_id,
            "skill_id": self.skill_id,
            "format_version": self.format_version,
            "manifest": thaw_json(self.manifest),
            "entrypoint": self.entrypoint,
            "content_digest": self.content_digest,
            "source_revision": self.source_revision,
            "scan_status": self.scan_status.value,
            "source_id": self.source_id,
            "files": [entry.to_mapping() for entry in self.files],
        }
