from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import NoReturn, Protocol, cast

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
)
from .scan_types import ScanState

__all__ = [
    "EvidenceKind",
    "EvidenceRecord",
    "EvidenceRecordReader",
    "EvidenceRecordResolver",
    "EvidenceReference",
    "EvidenceVerificationError",
    "EvidenceVerificationTarget",
    "PublishEvidence",
]

_ERROR_MESSAGE = "release evidence verification failed"
_TERMINAL_VERDICTS = frozenset({ScanState.PASSED, ScanState.FAILED})


class EvidenceKind(StrEnum):
    DEPENDENCY_CLOSURE = "dependency_closure"
    SKILL_SCAN = "skill_scan"
    SIGNATURE_PROVENANCE = "signature_provenance"


_KINDS = (
    EvidenceKind.DEPENDENCY_CLOSURE,
    EvidenceKind.SKILL_SCAN,
    EvidenceKind.SIGNATURE_PROVENANCE,
)
_FIELD_BY_KIND = {
    EvidenceKind.DEPENDENCY_CLOSURE: "dependency_closure",
    EvidenceKind.SKILL_SCAN: "scan_report",
    EvidenceKind.SIGNATURE_PROVENANCE: "signature_provenance",
}


def _require_kind(value: object) -> EvidenceKind:
    if type(value) is not EvidenceKind:
        raise TypeError("kind must be an EvidenceKind")
    return value


def _require_str(value: object, name: str) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact string")
    return value


def _snapshot_scope(value: object) -> CallerScope:
    if type(value) is not CallerScope:
        raise TypeError("scope must be a CallerScope")
    return CallerScope(
        _require_str(value.tenant_id, "tenant_id"),
        _require_str(value.caller_id, "caller_id"),
    )


def _snapshot_datetime(value: object, name: str) -> datetime:
    if type(value) is not datetime:
        raise TypeError(f"{name} must be an exact datetime")
    recorded_at = value
    ensure_aware(recorded_at, name)
    return recorded_at.astimezone(UTC)


def _snapshot_reference(value: object, expected_kind: EvidenceKind) -> EvidenceReference:
    if type(value) is not EvidenceReference:
        raise TypeError("publish evidence fields must be exact EvidenceReference or None")
    reference = replace(value)
    if reference.kind is not expected_kind:
        raise ValueError("publish evidence field does not match its evidence kind")
    return reference


def _snapshot_publish_evidence(value: object) -> PublishEvidence:
    if type(value) is not PublishEvidence:
        raise TypeError("references must be PublishEvidence")
    return replace(value)


def _snapshot_target(value: object) -> EvidenceVerificationTarget:
    if type(value) is not EvidenceVerificationTarget:
        raise TypeError("target must be an EvidenceVerificationTarget")
    return replace(value)


def _snapshot_record(value: object) -> EvidenceRecord:
    if type(value) is not EvidenceRecord:
        raise TypeError("evidence reader must return exact EvidenceRecord or None")
    return replace(value)


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    kind: EvidenceKind
    reference_id: str
    digest: str

    def __post_init__(self) -> None:
        _require_kind(self.kind)
        reference_id = _require_str(self.reference_id, "reference_id")
        digest = _require_str(self.digest, "digest")
        ensure_nonempty(reference_id, "reference_id")
        ensure_digest(digest, "digest")

    def to_mapping(self) -> dict[str, str]:
        return {
            "kind": self.kind.value,
            "reference_id": self.reference_id,
            "digest": self.digest,
        }


@dataclass(frozen=True, slots=True)
class PublishEvidence:
    dependency_closure: EvidenceReference | None = None
    scan_report: EvidenceReference | None = None
    signature_provenance: EvidenceReference | None = None

    def __post_init__(self) -> None:
        for kind in _KINDS:
            field = _FIELD_BY_KIND[kind]
            reference = getattr(self, field)
            if reference is not None:
                object.__setattr__(self, field, _snapshot_reference(reference, kind))

    @property
    def complete(self) -> bool:
        return self.missing() == ()

    def missing(self) -> tuple[EvidenceKind, ...]:
        missing: list[EvidenceKind] = []
        for kind in _KINDS:
            if getattr(self, _FIELD_BY_KIND[kind]) is None:
                missing.append(kind)
        return tuple(missing)

    def to_mapping(self) -> dict[str, dict[str, str] | None]:
        mapping: dict[str, dict[str, str] | None] = {}
        for kind in _KINDS:
            field = _FIELD_BY_KIND[kind]
            reference = cast(EvidenceReference | None, getattr(self, field))
            mapping[field] = None if reference is None else reference.to_mapping()
        return mapping


@dataclass(frozen=True, slots=True)
class EvidenceVerificationTarget:
    scope: CallerScope
    skill_id: str
    version_id: str
    content_digest: str
    lock_reference: str

    def __post_init__(self) -> None:
        scope = _snapshot_scope(self.scope)
        skill_id = _require_str(self.skill_id, "skill_id")
        version_id = _require_str(self.version_id, "version_id")
        content_digest = _require_str(self.content_digest, "content_digest")
        lock_reference = _require_str(self.lock_reference, "lock_reference")
        ensure_identifier(skill_id, "skill_id")
        ensure_identifier(version_id, "version_id")
        ensure_digest(content_digest, "content_digest")
        ensure_nonempty(lock_reference, "lock_reference")
        object.__setattr__(self, "scope", scope)


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    kind: EvidenceKind
    scope: CallerScope
    skill_id: str
    version_id: str
    content_digest: str
    reference_id: str
    digest: str
    recorded_at: datetime

    lock_reference: str
    verified: bool
    verdict: ScanState | None = None

    def __post_init__(self) -> None:
        _require_kind(self.kind)
        scope = _snapshot_scope(self.scope)
        skill_id = _require_str(self.skill_id, "skill_id")
        version_id = _require_str(self.version_id, "version_id")
        content_digest = _require_str(self.content_digest, "content_digest")
        reference_id = _require_str(self.reference_id, "reference_id")
        digest = _require_str(self.digest, "digest")
        recorded_at = _snapshot_datetime(self.recorded_at, "recorded_at")
        lock_reference = _require_str(self.lock_reference, "lock_reference")
        ensure_identifier(skill_id, "skill_id")
        ensure_identifier(version_id, "version_id")
        ensure_digest(content_digest, "content_digest")
        ensure_nonempty(reference_id, "reference_id")
        ensure_digest(digest, "digest")
        ensure_nonempty(lock_reference, "lock_reference")
        if type(self.verified) is not bool:
            raise TypeError("verified must be a bool")
        if self.kind is EvidenceKind.SKILL_SCAN:
            if type(self.verdict) is not ScanState:
                raise TypeError("skill scan records require a ScanState verdict")
            if self.verdict not in _TERMINAL_VERDICTS:
                raise ValueError("skill scan records require a terminal verdict")
        elif self.verdict is not None:
            raise ValueError("only skill scan records may carry a scan verdict")
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "recorded_at", recorded_at)


class EvidenceRecordReader(Protocol):
    def load(
        self, *, scope: CallerScope, kind: EvidenceKind, reference_id: str
    ) -> EvidenceRecord | None: ...


class EvidenceVerificationError(ValueError):
    pass


def _reject() -> NoReturn:
    raise EvidenceVerificationError(_ERROR_MESSAGE)


def _verify_record(
    target: EvidenceVerificationTarget,
    reference: EvidenceReference,
    record: EvidenceRecord,
) -> None:
    if (
        record.kind is not reference.kind
        or (record.scope.tenant_id, record.scope.caller_id)
        != (target.scope.tenant_id, target.scope.caller_id)
        or record.skill_id != target.skill_id
        or record.version_id != target.version_id
        or record.content_digest != target.content_digest
        or record.lock_reference != target.lock_reference
        or record.reference_id != reference.reference_id
        or record.digest != reference.digest
    ):
        _reject()
    if record.verified is not True:
        _reject()
    if record.kind is EvidenceKind.SKILL_SCAN and record.verdict is not ScanState.PASSED:
        _reject()


def _reference_from_record(record: EvidenceRecord) -> EvidenceReference:
    return EvidenceReference(
        kind=record.kind,
        reference_id=record.reference_id,
        digest=record.digest,
    )


class EvidenceRecordResolver:
    __slots__ = ("_reader",)

    def __init__(self, reader: EvidenceRecordReader) -> None:
        self._reader = reader

    def resolve(
        self, *, target: EvidenceVerificationTarget, references: PublishEvidence
    ) -> PublishEvidence:
        if type(target) is not EvidenceVerificationTarget:
            raise TypeError("target must be an EvidenceVerificationTarget")
        if type(references) is not PublishEvidence:
            raise TypeError("references must be PublishEvidence")
        target_snapshot = _snapshot_target(target)
        references_snapshot = _snapshot_publish_evidence(references)
        if not references_snapshot.complete:
            _reject()

        records: list[EvidenceRecord] = []
        for kind in _KINDS:
            reference = cast(EvidenceReference, getattr(references_snapshot, _FIELD_BY_KIND[kind]))
            reader_scope = CallerScope(
                target_snapshot.scope.tenant_id, target_snapshot.scope.caller_id
            )
            record = self._reader.load(
                scope=reader_scope,
                kind=kind,
                reference_id=reference.reference_id,
            )
            if record is None:
                _reject()
            record_snapshot = _snapshot_record(record)
            _verify_record(target_snapshot, reference, record_snapshot)
            records.append(record_snapshot)

        return PublishEvidence(
            dependency_closure=_reference_from_record(records[0]),
            scan_report=_reference_from_record(records[1]),
            signature_provenance=_reference_from_record(records[2]),
        )
