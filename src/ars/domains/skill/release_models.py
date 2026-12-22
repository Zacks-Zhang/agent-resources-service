from __future__ import annotations

import threading
import weakref
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import NoReturn, cast

from .artifact_scope import CallerScope, ensure_digest, ensure_identifier, ensure_nonempty
from .release_evidence import EvidenceVerificationTarget, PublishEvidence
from .release_proof import VerificationAuthority, VerificationProof, VerifiedEvidence

_ERROR = "release state transition failed"


class ReleaseState(StrEnum):
    DRAFT = "draft"
    RESOLVING = "resolving"
    SCANNING = "scanning"
    VERIFIED = "verified"
    PUBLISHED = "published"
    DEPRECATED = "deprecated"


class ReleaseStateError(ValueError):
    pass


def _text(value: object, name: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{name} must be an exact string")
    return value


def _scope(value: object) -> CallerScope:
    if type(value) is not CallerScope:
        raise TypeError("scope must be a CallerScope")
    return CallerScope(_text(value.tenant_id, "tenant_id"), _text(value.caller_id, "caller_id"))


@dataclass(frozen=True, slots=True)
class ReleaseIdentity:
    scope: CallerScope
    skill_id: str
    version_id: str
    content_digest: str
    lock_reference: str

    def __post_init__(self) -> None:
        scope = _scope(self.scope)
        skill_id = _text(self.skill_id, "skill_id")
        version_id = _text(self.version_id, "version_id")
        content_digest = _text(self.content_digest, "content_digest")
        lock_reference = _text(self.lock_reference, "lock_reference")
        ensure_identifier(skill_id, "skill_id")
        ensure_identifier(version_id, "version_id")
        ensure_digest(content_digest, "content_digest")
        ensure_nonempty(lock_reference, "lock_reference")
        object.__setattr__(self, "scope", scope)

    @property
    def target(self) -> EvidenceVerificationTarget:
        return EvidenceVerificationTarget(
            scope=self.scope,
            skill_id=self.skill_id,
            version_id=self.version_id,
            content_digest=self.content_digest,
            lock_reference=self.lock_reference,
        )


def _snapshot_identity(value: object) -> ReleaseIdentity:
    if type(value) is not ReleaseIdentity:
        raise TypeError("identity must be a ReleaseIdentity")
    return ReleaseIdentity(
        scope=value.scope,
        skill_id=value.skill_id,
        version_id=value.version_id,
        content_digest=value.content_digest,
        lock_reference=value.lock_reference,
    )


def _snapshot_evidence(value: PublishEvidence) -> PublishEvidence:
    return replace(value)


@dataclass(frozen=True, slots=True)
class _ProofSnapshot:
    proof_id: str
    identity: ReleaseIdentity
    evidence: PublishEvidence
    issued_at: datetime
    signature: str

    def restore(self) -> VerificationProof:
        return VerificationProof.from_stored(
            proof_id=self.proof_id,
            target=self.identity.target,
            evidence=_snapshot_evidence(self.evidence),
            issued_at=self.issued_at,
            signature=self.signature,
        )


@dataclass(frozen=True, slots=True)
class _ReleaseRecord:
    stage_type: type[_Stage]
    status: ReleaseState
    identity: ReleaseIdentity
    proof: _ProofSnapshot | None = None
    evidence: PublishEvidence | None = None
    proof_id: str | None = None


_RELEASES: dict[int, _ReleaseRecord] = {}
_RELEASE_LOCK = threading.RLock()


def _forget(key: int) -> None:
    with _RELEASE_LOCK:
        _RELEASES.pop(key, None)


def _register[T: "_Stage"](stage_type: type[T], record: _ReleaseRecord) -> T:
    stage = object.__new__(stage_type)
    key = id(stage)
    with _RELEASE_LOCK:
        weakref.finalize(stage, _forget, key)
        _RELEASES[key] = record
    return stage


def _record(value: object) -> _ReleaseRecord:
    with _RELEASE_LOCK:
        record = _RELEASES.get(id(value))
    if record is None or type(value) is not record.stage_type:
        raise ReleaseStateError(_ERROR)
    return record


def _require[T: "_Stage"](value: object, expected: type[T]) -> _ReleaseRecord:
    if type(value) is not expected:
        raise ReleaseStateError(_ERROR)
    return _record(value)


class _Stage:
    __slots__ = ("__weakref__",)

    def __new__(cls, *args: object, **kwargs: object) -> NoReturn:
        raise TypeError("release states cannot be constructed publicly")

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("release states are immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("release states are immutable")

    def __eq__(self, other: object) -> bool:
        return self is other

    __hash__ = object.__hash__

    @property
    def identity(self) -> ReleaseIdentity:
        return _snapshot_identity(_record(self).identity)

    @property
    def target(self) -> EvidenceVerificationTarget:
        return self.identity.target

    @property
    def status(self) -> ReleaseState:
        return _record(self).status


@dataclass(frozen=True, slots=True)
class DraftRelease:
    identity: ReleaseIdentity

    def __post_init__(self) -> None:
        object.__setattr__(self, "identity", _snapshot_identity(self.identity))

    @property
    def status(self) -> ReleaseState:
        return ReleaseState.DRAFT

    @property
    def target(self) -> EvidenceVerificationTarget:
        return self.identity.target

    def begin_resolving(self) -> ResolvingRelease:
        record = _ReleaseRecord(
            ResolvingRelease, ReleaseState.RESOLVING, _snapshot_identity(self.identity)
        )
        return _register(ResolvingRelease, record)


class ResolvingRelease(_Stage):
    __slots__ = ()

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        raise TypeError("release states cannot be subclassed")

    def begin_scanning(self) -> ScanningRelease:
        record = _require(self, ResolvingRelease)
        next_record = _ReleaseRecord(
            ScanningRelease, ReleaseState.SCANNING, _snapshot_identity(record.identity)
        )
        return _register(ScanningRelease, next_record)


class ScanningRelease(_Stage):
    __slots__ = ()

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        raise TypeError("release states cannot be subclassed")

    def verify(
        self,
        *,
        proof: VerificationProof,
        capability: VerifiedEvidence,
    ) -> VerifiedRelease:
        record = _require(self, ScanningRelease)
        if type(proof) is not VerificationProof:
            raise TypeError("proof must be a VerificationProof")
        if type(capability) is not VerifiedEvidence:
            raise TypeError("capability must be a VerifiedEvidence")
        proof_snapshot = _ProofSnapshot(
            proof.proof_id,
            _snapshot_identity(record.identity),
            _snapshot_evidence(proof.evidence),
            proof.issued_at,
            proof.signature,
        )
        target = proof_snapshot.identity.target
        evidence = _snapshot_evidence(capability.consume(proof=proof, target=target))
        verified = _ReleaseRecord(
            VerifiedRelease,
            ReleaseState.VERIFIED,
            _snapshot_identity(record.identity),
            proof_snapshot,
            evidence,
            proof_snapshot.proof_id,
        )
        return _register(VerifiedRelease, verified)


class VerifiedRelease(_Stage):
    __slots__ = ()

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        raise TypeError("release states cannot be subclassed")

    @property
    def evidence(self) -> PublishEvidence:
        return _snapshot_evidence(cast(PublishEvidence, _require(self, VerifiedRelease).evidence))

    @property
    def proof_id(self) -> str:
        return cast(str, _require(self, VerifiedRelease).proof_id)

    def publish(self, *, authority: VerificationAuthority) -> PublishedRelease:
        record = _require(self, VerifiedRelease)
        if type(authority) is not VerificationAuthority:
            raise TypeError("authority must be a VerificationAuthority")
        proof = cast(_ProofSnapshot, record.proof).restore()
        target = record.identity.target
        capability = authority.verify(proof, target=target)
        evidence = _snapshot_evidence(capability.consume(proof=proof, target=target))
        published = _ReleaseRecord(
            PublishedRelease,
            ReleaseState.PUBLISHED,
            _snapshot_identity(record.identity),
            evidence=evidence,
            proof_id=cast(str, record.proof_id),
        )
        return _register(PublishedRelease, published)


class PublishedRelease(_Stage):
    __slots__ = ()

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        raise TypeError("release states cannot be subclassed")

    @property
    def evidence(self) -> PublishEvidence:
        return _snapshot_evidence(cast(PublishEvidence, _require(self, PublishedRelease).evidence))

    @property
    def proof_id(self) -> str:
        return cast(str, _require(self, PublishedRelease).proof_id)

    def deprecate(self) -> DeprecatedRelease:
        record = _require(self, PublishedRelease)
        deprecated = _ReleaseRecord(
            DeprecatedRelease,
            ReleaseState.DEPRECATED,
            _snapshot_identity(record.identity),
            evidence=_snapshot_evidence(cast(PublishEvidence, record.evidence)),
            proof_id=cast(str, record.proof_id),
        )
        return _register(DeprecatedRelease, deprecated)

    def rollback(self) -> DraftRelease:
        record = _require(self, PublishedRelease)
        return DraftRelease(_snapshot_identity(record.identity))


class DeprecatedRelease(_Stage):
    __slots__ = ()

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        raise TypeError("release states cannot be subclassed")

    @property
    def evidence(self) -> PublishEvidence:
        return _snapshot_evidence(cast(PublishEvidence, _require(self, DeprecatedRelease).evidence))

    @property
    def proof_id(self) -> str:
        return cast(str, _require(self, DeprecatedRelease).proof_id)

    def rollback(self) -> DraftRelease:
        record = _require(self, DeprecatedRelease)
        return DraftRelease(_snapshot_identity(record.identity))
