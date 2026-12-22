"""Skill release state machine bound to one trusted verification authority.

Lifecycle wrappers for the same authority share retired proof ids. Successful
verification retires a proof across rollback, which requires a fresh proof;
deprecation retains the published evidence snapshot. The guarantee covers
ordinary callers of the public API. Under user decision A, arbitrary code
execution in the same process, private-symbol introspection or imports, global
rewrites, and monkeypatching are explicitly out of scope; R-003 is not claimed.
"""

from __future__ import annotations

import threading
import weakref
from dataclasses import dataclass
from enum import StrEnum
from typing import NoReturn, cast

from .artifact_scope import CallerScope, ensure_digest, ensure_identifier, ensure_nonempty
from .release_evidence import EvidenceVerificationTarget, PublishEvidence
from .release_proof import VerificationAuthority, VerificationProof, VerifiedSnapshot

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
        value.scope, value.skill_id, value.version_id, value.content_digest, value.lock_reference
    )


def _snapshot_evidence(value: PublishEvidence) -> PublishEvidence:
    return PublishEvidence(value.dependency_closure, value.scan_report, value.signature_provenance)


def _snapshot_view(value: VerifiedSnapshot) -> VerifiedSnapshot:
    return VerifiedSnapshot(
        value.proof_id, value.target, value.evidence, value.issued_at, value.signature
    )


@dataclass(frozen=True, slots=True)
class _ReleaseRecord:
    stage_type: type[_Stage]
    status: ReleaseState
    identity: ReleaseIdentity
    lifecycle: ReleaseLifecycle
    snapshot: VerifiedSnapshot | None = None
    generation: int = 0


@dataclass(slots=True)
class _LifecycleState:
    used: set[str]
    published: set[str]
    rollbacks: dict[ReleaseIdentity, int]


_RELEASES: dict[int, _ReleaseRecord] = {}
_LIFECYCLES: dict[int, tuple[VerificationAuthority, _LifecycleState]] = {}
_AUTHORITY_STATES: dict[int, _LifecycleState] = {}
_LOCK = threading.RLock()


def _forget[T](registry: dict[int, T], key: int) -> None:
    with _LOCK:
        registry.pop(key, None)


def _register[T: "_Stage"](stage_type: type[T], record: _ReleaseRecord) -> T:
    stage = object.__new__(stage_type)
    key = id(stage)
    with _LOCK:
        weakref.finalize(stage, _forget, _RELEASES, key)
        _RELEASES[key] = record
    return stage


def _next_stage[T: "_Stage"](
    record: _ReleaseRecord,
    stage_type: type[T],
    status: ReleaseState,
    snapshot: VerifiedSnapshot | None = None,
    generation: int | None = None,
) -> T:
    next_record = _ReleaseRecord(
        stage_type,
        status,
        _snapshot_identity(record.identity),
        record.lifecycle,
        snapshot,
        record.generation if generation is None else generation,
    )
    return _register(stage_type, next_record)


def _record(value: object) -> _ReleaseRecord:
    with _LOCK:
        record = _RELEASES.get(id(value))
    if record is None or type(value) is not record.stage_type:
        raise ReleaseStateError(_ERROR)
    return record


def _require[T: "_Stage"](value: object, expected: type[T]) -> _ReleaseRecord:
    if type(value) is not expected:
        raise ReleaseStateError(_ERROR)
    return _record(value)


def _lifecycle(value: object) -> tuple[VerificationAuthority, _LifecycleState]:
    if type(value) is not ReleaseLifecycle:
        raise ReleaseStateError(_ERROR)
    with _LOCK:
        record = _LIFECYCLES.get(id(value))
    if record is None:
        raise ReleaseStateError(_ERROR)
    return record


def _rollback(record: _ReleaseRecord) -> DraftRelease:
    _, state = _lifecycle(record.lifecycle)
    with _LOCK:
        generation = state.rollbacks.get(record.identity, 0) + 1
        state.rollbacks[record.identity] = generation
        return _next_stage(record, DraftRelease, ReleaseState.DRAFT, generation=generation)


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


class _EvidencedStage(_Stage):
    __slots__ = ()

    @property
    def snapshot(self) -> VerifiedSnapshot:
        return _snapshot_view(cast(VerifiedSnapshot, _record(self).snapshot))

    @property
    def evidence(self) -> PublishEvidence:
        return _snapshot_evidence(self.snapshot.evidence)

    @property
    def proof_id(self) -> str:
        return self.snapshot.proof_id


class ReleaseLifecycle:
    __slots__ = ("__weakref__",)

    def __init__(self, authority: VerificationAuthority) -> None:
        if type(authority) is not VerificationAuthority:
            raise TypeError("authority must be a VerificationAuthority")
        key = id(self)
        authority_key = id(authority)
        with _LOCK:
            if key in _LIFECYCLES:
                raise ReleaseStateError(_ERROR)
            state = _AUTHORITY_STATES.get(authority_key)
            if state is None:
                state = _LifecycleState(set(), set(), {})
                _AUTHORITY_STATES[authority_key] = state
                weakref.finalize(authority, _forget, _AUTHORITY_STATES, authority_key)
            weakref.finalize(self, _forget, _LIFECYCLES, key)
            _LIFECYCLES[key] = (authority, state)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("ReleaseLifecycle is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("ReleaseLifecycle is immutable")

    def start(self, identity: ReleaseIdentity) -> DraftRelease:
        _lifecycle(self)
        record = _ReleaseRecord(
            DraftRelease, ReleaseState.DRAFT, _snapshot_identity(identity), self
        )
        return _register(DraftRelease, record)


class DraftRelease(_Stage):
    __slots__ = ()

    def begin_resolving(self) -> ResolvingRelease:
        return _next_stage(_require(self, DraftRelease), ResolvingRelease, ReleaseState.RESOLVING)


class ResolvingRelease(_Stage):
    __slots__ = ()

    def begin_scanning(self) -> ScanningRelease:
        return _next_stage(_require(self, ResolvingRelease), ScanningRelease, ReleaseState.SCANNING)


class ScanningRelease(_Stage):
    __slots__ = ()

    def verify(self, *, proof: VerificationProof) -> VerifiedRelease:
        record = _require(self, ScanningRelease)
        if type(proof) is not VerificationProof:
            raise TypeError("proof must be a VerificationProof")
        authority, state = _lifecycle(record.lifecycle)
        target = record.identity.target
        with _LOCK:
            capability = authority.verify(proof, target=target)
            snapshot = capability.consume(proof=proof, target=target)
            if snapshot.proof_id in state.used:
                raise ReleaseStateError(_ERROR)
            state.used.add(snapshot.proof_id)
            generation = state.rollbacks.get(record.identity, 0)
            return _next_stage(record, VerifiedRelease, ReleaseState.VERIFIED, snapshot, generation)


class VerifiedRelease(_EvidencedStage):
    __slots__ = ()

    def publish(self) -> PublishedRelease:
        record = _require(self, VerifiedRelease)
        stored = cast(VerifiedSnapshot, record.snapshot)
        authority, state = _lifecycle(record.lifecycle)
        target = stored.target
        with _LOCK:
            if record.generation != state.rollbacks.get(record.identity, 0):
                raise ReleaseStateError(_ERROR)
            if stored.proof_id in state.published:
                raise ReleaseStateError(_ERROR)
            proof = stored.proof
            capability = authority.verify(proof, target=target)
            snapshot = capability.consume(proof=proof, target=target)
            state.published.add(stored.proof_id)
            return _next_stage(record, PublishedRelease, ReleaseState.PUBLISHED, snapshot)


class PublishedRelease(_EvidencedStage):
    __slots__ = ()

    def deprecate(self) -> DeprecatedRelease:
        record = _require(self, PublishedRelease)
        return _next_stage(record, DeprecatedRelease, ReleaseState.DEPRECATED, record.snapshot)

    def rollback(self) -> DraftRelease:
        return _rollback(_require(self, PublishedRelease))


class DeprecatedRelease(_EvidencedStage):
    __slots__ = ()

    def rollback(self) -> DraftRelease:
        return _rollback(_require(self, DeprecatedRelease))
