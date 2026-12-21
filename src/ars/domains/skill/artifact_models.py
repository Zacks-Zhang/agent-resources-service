"""Internal metadata and immutable version models for Skill root artifacts."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import cast

from .artifact_digest import version_content_digest
from .artifact_errors import ContentDigestMismatch
from .artifact_scope import (
    CallerScope,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_optional_aware,
    ensure_positive,
    ensure_text,
    thaw_json,
)
from .file_models import SkillFile, normalize_relative_path, validate_file_set
from .scan_types import ScanState

_MAX_FILES, _MAX_REVISION_LENGTH = 256, 1024
_TERMINAL_SCAN_STATES = frozenset({ScanState.PASSED, ScanState.FAILED})


class SkillVisibility(StrEnum):
    PRIVATE = "private"
    TENANT = "tenant"
    PUBLIC = "public"


def _require_caller(caller: object) -> None:
    if not isinstance(caller, CallerScope):
        raise TypeError("caller must be a CallerScope")


def _freeze_strings(value: object, name: str, *, limit: int, item_limit: int) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise TypeError(f"{name} must be a tuple or list of strings")
    entries = tuple(value)
    if len(entries) > limit:
        raise ValueError(f"{name} must not exceed {limit} entries")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, str):
            raise TypeError(f"{name} must contain only strings")
        ensure_text(entry, f"{name} entry", limit=item_limit)
        if entry in seen:
            raise ValueError(f"{name} must not contain duplicates")
        seen.add(entry)
    return entries


@dataclass(frozen=True, slots=True)
class Skill:
    caller: CallerScope
    skill_id: str
    name: str
    tags: tuple[str, ...] = ()
    visibility: SkillVisibility = SkillVisibility.PRIVATE
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        _require_caller(self.caller)
        ensure_identifier(self.skill_id, "skill_id")
        ensure_text(self.name, "name", limit=255)
        tags = _freeze_strings(self.tags, "tags", limit=64, item_limit=64)
        object.__setattr__(self, "tags", tags)
        if not isinstance(self.visibility, SkillVisibility):
            raise TypeError("visibility must be a SkillVisibility")
        ensure_optional_aware(self.created_at, "created_at")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.skill_id)


@dataclass(frozen=True, slots=True)
class SkillSource:
    caller: CallerScope
    source_id: str
    kind: str
    namespace: str
    allowlist: tuple[str, ...] = ()
    enabled: bool = True
    revision: int = 1
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        _require_caller(self.caller)
        ensure_identifier(self.source_id, "source_id")
        ensure_identifier(self.kind, "kind")
        ensure_text(self.namespace, "namespace", limit=255)
        allowlist = _freeze_strings(self.allowlist, "allowlist", limit=256, item_limit=255)
        object.__setattr__(self, "allowlist", allowlist)
        if type(self.enabled) is not bool:
            raise TypeError("enabled must be a boolean")
        ensure_positive(self.revision, "revision")
        ensure_optional_aware(self.created_at, "created_at")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.source_id)


@dataclass(frozen=True, slots=True)
class SkillVersion:
    caller: CallerScope
    version_id: str
    skill_id: str
    format_version: str
    manifest: Mapping[str, object]
    entrypoint: str
    files: tuple[SkillFile, ...]
    content_digest: str
    source_revision: str
    scan_state: ScanState
    source_id: str | None = None
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        _require_caller(self.caller)
        ensure_identifier(self.version_id, "version_id")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.format_version, "format_version")
        ensure_text(self.source_revision, "source_revision", limit=_MAX_REVISION_LENGTH)
        if (
            not isinstance(self.scan_state, ScanState)
            or self.scan_state not in _TERMINAL_SCAN_STATES
        ):
            raise ValueError("scan_state must be a terminal ScanState")
        files = validate_file_set(self.files)
        if len(files) > _MAX_FILES:
            raise ValueError("files must not exceed 256 entries")
        entrypoint = normalize_relative_path(self.entrypoint)
        ensure_digest(self.content_digest, "content_digest")
        if self.source_id is not None:
            ensure_identifier(self.source_id, "source_id")
        ensure_optional_aware(self.created_at, "created_at")
        manifest = ensure_json_object(self.manifest, "manifest")
        normalized_manifest = cast(Mapping[str, object], thaw_json(manifest))
        actual = version_content_digest(
            format_version=self.format_version,
            manifest=normalized_manifest,
            entrypoint=entrypoint,
            files=files,
        )
        if actual != self.content_digest:
            raise ContentDigestMismatch()
        object.__setattr__(self, "manifest", manifest)
        object.__setattr__(self, "entrypoint", entrypoint)
        object.__setattr__(self, "files", files)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.version_id)
