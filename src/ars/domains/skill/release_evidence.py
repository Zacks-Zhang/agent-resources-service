from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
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
    if not isinstance(value, EvidenceKind):
        raise TypeError("kind must be an EvidenceKind")
    return value


def _require_scope(value: object) -> CallerScope:
    if not isinstance(value, CallerScope):
        raise TypeError("scope must be a CallerScope")
    return value


def _ensure_reference(value: object, kind: EvidenceKind) -> None:
    if value is None:
        return
    if not isinstance(value, EvidenceReference):
        raise TypeError("publish evidence fields must be EvidenceReference or None")
    if value.kind is not kind:
        raise ValueError("publish evidence field does not match its evidence kind")


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    kind: EvidenceKind
    reference_id: str
    digest: str

    def __post_init__(self) -> None:
        _require_kind(self.kind)
        ensure_nonempty(self.reference_id, "reference_id")
        ensure_digest(self.digest, "digest")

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
            _ensure_reference(getattr(self, _FIELD_BY_KIND[kind]), kind)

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
        _require_scope(self.scope)
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_digest(self.content_digest, "content_digest")
        ensure_nonempty(self.lock_reference, "lock_reference")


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
        _require_scope(self.scope)
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_digest(self.content_digest, "content_digest")
        ensure_nonempty(self.reference_id, "reference_id")
        ensure_digest(self.digest, "digest")
        ensure_aware(self.recorded_at, "recorded_at")
        ensure_nonempty(self.lock_reference, "lock_reference")
        if type(self.verified) is not bool:
            raise TypeError("verified must be a bool")
        if self.kind is EvidenceKind.SKILL_SCAN:
            if not isinstance(self.verdict, ScanState):
                raise TypeError("skill scan records require a ScanState verdict")
            if self.verdict not in _TERMINAL_VERDICTS:
                raise ValueError("skill scan records require a terminal verdict")
        elif self.verdict is not None:
            raise ValueError("only skill scan records may carry a scan verdict")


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
        or record.scope != target.scope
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
        if not isinstance(target, EvidenceVerificationTarget):
            raise TypeError("target must be an EvidenceVerificationTarget")
        if not isinstance(references, PublishEvidence):
            raise TypeError("references must be PublishEvidence")
        if not references.complete:
            _reject()

        records: list[EvidenceRecord] = []
        for kind in _KINDS:
            reference = cast(EvidenceReference, getattr(references, _FIELD_BY_KIND[kind]))
            record = self._reader.load(
                scope=target.scope,
                kind=kind,
                reference_id=reference.reference_id,
            )
            if record is None:
                _reject()
            if not isinstance(record, EvidenceRecord):
                raise TypeError("evidence reader must return EvidenceRecord or None")
            _verify_record(target, reference, record)
            records.append(record)

        return PublishEvidence(
            dependency_closure=_reference_from_record(records[0]),
            scan_report=_reference_from_record(records[1]),
            signature_provenance=_reference_from_record(records[2]),
        )
