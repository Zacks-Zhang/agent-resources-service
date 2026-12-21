from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from typing import ClassVar

from ars.contracts.canonicalization import canonical_bytes, sha256_digest
from ars.kernel.events.models import TRACE_ID, Aggregate, EventDraft

from .artifact_models import SkillSource, SkillVersion
from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_positive,
    ensure_same_caller,
    ensure_text,
)
from .scan_types import ScanState

# fmt: off
__all__ = ["SkillArtifactRevokedPayload", "SkillEvent", "SkillEventType", "SkillSourceChange",
    "SkillSourceChangedPayload", "SkillVersionCreatedPayload"]
# fmt: on


class SkillEventType(StrEnum):
    SOURCE_CHANGED = "skill.source.changed"
    VERSION_CREATED = "skill.version.created"
    ARTIFACT_REVOKED = "skill.artifact.revoked"


class SkillSourceChange(StrEnum):
    CREATED = "created"
    UPDATED = "updated"
    SYNCED = "synced"
    REVOKED = "revoked"


def _caller(value: object) -> None:
    if not isinstance(value, CallerScope):
        raise TypeError("caller must be a CallerScope")


def _trace_id(value: object) -> None:
    if not isinstance(value, str) or TRACE_ID.fullmatch(value) is None or value == "0" * 32:
        raise ValueError("trace_id must be nonzero 32-character lowercase hex")


def _mapping(payload: Payload) -> dict[str, object]:
    return {
        key: value.value if isinstance(value, StrEnum) else value
        for key, value in asdict(payload).items()
    }


@dataclass(frozen=True, slots=True)
class SkillSourceChangedPayload:
    source_id: str
    revision: int
    enabled: bool
    change: SkillSourceChange

    def __post_init__(self) -> None:
        ensure_identifier(self.source_id, "source_id")
        ensure_positive(self.revision, "revision")
        canonical_bytes(self.revision)
        if type(self.enabled) is not bool:
            raise TypeError("enabled must be a boolean")
        if not isinstance(self.change, SkillSourceChange):
            raise TypeError("change must be a SkillSourceChange")


@dataclass(frozen=True, slots=True)
class SkillVersionCreatedPayload:
    skill_id: str
    version_id: str
    content_digest: str
    scan_state: ScanState

    def __post_init__(self) -> None:
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_digest(self.content_digest, "content_digest")
        if not isinstance(self.scan_state, ScanState) or self.scan_state not in {
            ScanState.PASSED,
            ScanState.FAILED,
        }:
            raise ValueError("scan_state must be terminal")


@dataclass(frozen=True, slots=True)
class SkillArtifactRevokedPayload:
    revocation_id: str
    artifact_digest: str
    reason: str
    evidence_ref: str

    def __post_init__(self) -> None:
        ensure_identifier(self.revocation_id, "revocation_id")
        ensure_digest(self.artifact_digest, "artifact_digest")
        ensure_text(self.reason, "reason", limit=1024)
        ensure_text(self.evidence_ref, "evidence_ref", limit=2048)
        canonical_bytes([self.reason, self.evidence_ref])


Payload = SkillSourceChangedPayload | SkillVersionCreatedPayload | SkillArtifactRevokedPayload
_IDS = {SkillSourceChangedPayload: "source_id", SkillVersionCreatedPayload: "skill_id"}
_PAYLOADS: dict[type[Payload], str] = {
    SkillSourceChangedPayload: "skill.source.changed",
    SkillVersionCreatedPayload: "skill.version.created",
    SkillArtifactRevokedPayload: "skill.artifact.revoked",
}


@dataclass(frozen=True, slots=True)
class SkillEvent:
    caller: CallerScope
    aggregate_id: str
    event_type: SkillEventType
    occurred_at: datetime
    event_id: str
    trace_id: str
    payload: Payload
    schema_version: ClassVar[str] = "1.0.0"

    def __post_init__(self) -> None:
        _caller(self.caller)
        ensure_identifier(self.aggregate_id, "aggregate_id")
        if not isinstance(self.event_type, SkillEventType):
            raise TypeError("event_type must be a SkillEventType")
        if _PAYLOADS.get(type(self.payload)) != self.event_type.value:
            raise TypeError("payload must match event_type")
        key = _IDS.get(type(self.payload))
        if key is not None and getattr(self.payload, key) != self.aggregate_id:
            raise ValueError("payload identifier must match aggregate_id")
        ensure_aware(self.occurred_at, "occurred_at")
        ensure_identifier(self.event_id, "event_id")
        _trace_id(self.trace_id)

    @property
    def payload_hash(self) -> str:
        return "sha256:" + sha256_digest(_mapping(self.payload))

    def to_kernel_draft(self, caller: CallerScope) -> EventDraft:
        _caller(caller)
        ensure_same_caller(caller, self.caller)
        return EventDraft(
            aggregate=Aggregate(
                "skill", self.caller.tenant_id, self.caller.caller_id, self.aggregate_id
            ),
            event_id=self.event_id,
            event_type=self.event_type.value,
            occurred_at=self.occurred_at,
            schema_version=self.schema_version,
            trace_id=self.trace_id,
            payload=_mapping(self.payload),
            payload_hash=self.payload_hash,
        )

    @classmethod
    def source_changed(  # noqa: PLR0913 - fixed explicit event envelope contract
        cls,
        caller: CallerScope,
        source: SkillSource,
        change: SkillSourceChange,
        *,
        event_id: str,
        trace_id: str,
        occurred_at: datetime,
    ) -> SkillEvent:
        _caller(caller)
        if not isinstance(source, SkillSource):
            raise TypeError("source must be a SkillSource")
        ensure_same_caller(caller, source.caller)
        payload = SkillSourceChangedPayload(
            source.source_id, source.revision, source.enabled, change
        )
        return cls(
            caller,
            source.source_id,
            SkillEventType.SOURCE_CHANGED,
            occurred_at,
            event_id,
            trace_id,
            payload,
        )

    @classmethod
    def version_created(
        cls,
        caller: CallerScope,
        version: SkillVersion,
        *,
        event_id: str,
        trace_id: str,
        occurred_at: datetime,
    ) -> SkillEvent:
        _caller(caller)
        if not isinstance(version, SkillVersion):
            raise TypeError("version must be a SkillVersion")
        ensure_same_caller(caller, version.caller)
        payload = SkillVersionCreatedPayload(
            version.skill_id, version.version_id, version.content_digest, version.scan_state
        )
        return cls(
            caller,
            version.skill_id,
            SkillEventType.VERSION_CREATED,
            occurred_at,
            event_id,
            trace_id,
            payload,
        )

    @classmethod
    def artifact_revoked(  # noqa: PLR0913 - fixed explicit revocation contract
        cls,
        caller: CallerScope,
        aggregate_id: str,
        revocation_id: str,
        artifact_digest: str,
        *,
        reason: str,
        evidence_ref: str,
        event_id: str,
        trace_id: str,
        occurred_at: datetime,
    ) -> SkillEvent:
        _caller(caller)
        payload = SkillArtifactRevokedPayload(revocation_id, artifact_digest, reason, evidence_ref)
        return cls(
            caller,
            aggregate_id,
            SkillEventType.ARTIFACT_REVOKED,
            occurred_at,
            event_id,
            trace_id,
            payload,
        )
