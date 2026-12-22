"""Immutable release deletion plans and caller-scoped revocation facts.

Revocation is derived from independent facts and never stored on a release.
Deletion first blocks new resolution, then schedules cleanup without ever
covering retained artifacts or rewriting release, evidence, or proof history.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime

from ars.contracts.canonicalization import canonical_bytes, sha256_digest

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_text,
)
from .release_models import DeprecatedRelease, PublishedRelease, ReleaseIdentity

__all__ = [
    "DeletionPlan",
    "RevocationFact",
    "RevocationFactReference",
    "blocks_new_resolution",
    "is_revoked",
    "plan_deletion",
    "revocation_reference",
    "schedule_cleanup",
]


def _text(value: object, name: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{name} must be an exact string")
    return value


def _scope(value: object) -> CallerScope:
    if type(value) is not CallerScope:
        raise TypeError("scope must be a CallerScope")
    return CallerScope(_text(value.tenant_id, "tenant_id"), _text(value.caller_id, "caller_id"))


def _datetime(value: object, name: str) -> datetime:
    if type(value) is not datetime:
        raise TypeError(f"{name} must be an exact datetime")
    ensure_aware(value, name)
    return value.astimezone(UTC)


def _positive(value: object, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _digest(value: object, name: str) -> str:
    digest = _text(value, name)
    ensure_digest(digest, name)
    return digest


def _digests(value: object, name: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise TypeError(f"{name} must be an exact tuple")
    return tuple(sorted({_digest(item, name) for item in value}))


@dataclass(frozen=True, slots=True)
class RevocationFact:
    scope: CallerScope
    revocation_id: str
    subject_digest: str
    reason: str
    evidence_ref: str
    recorded_at: datetime
    sequence: int

    def __post_init__(self) -> None:
        scope = _scope(self.scope)
        revocation_id = _text(self.revocation_id, "revocation_id")
        _digest(self.subject_digest, "subject_digest")
        reason = _text(self.reason, "reason")
        evidence_ref = _text(self.evidence_ref, "evidence_ref")
        recorded_at = _datetime(self.recorded_at, "recorded_at")
        sequence = _positive(self.sequence, "sequence")
        ensure_identifier(revocation_id, "revocation_id")
        ensure_text(reason, "reason", limit=1024)
        ensure_text(evidence_ref, "evidence_ref", limit=2048)
        if reason.strip() != reason or evidence_ref.strip() != evidence_ref:
            raise ValueError("reason and evidence_ref must be trimmed")
        canonical_bytes([reason, evidence_ref, sequence])
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "recorded_at", recorded_at)


@dataclass(frozen=True, slots=True)
class RevocationFactReference:
    index_ref: str
    index_digest: str
    watermark: int

    def __post_init__(self) -> None:
        index_ref = _text(self.index_ref, "index_ref")
        ensure_nonempty(index_ref, "index_ref")
        index_digest = _digest(self.index_digest, "index_digest")
        watermark = _positive(self.watermark, "watermark")
        object.__setattr__(self, "index_digest", index_digest)
        object.__setattr__(self, "watermark", watermark)

    def to_mapping(self) -> dict[str, object]:
        reference = replace(self)
        return {
            "revocation_index_ref": reference.index_ref,
            "index_digest": reference.index_digest,
            "watermark": reference.watermark,
        }


@dataclass(frozen=True, slots=True)
class DeletionPlan:
    identity: ReleaseIdentity
    blocked_at: datetime
    cleanup_candidate_digests: tuple[str, ...]
    retained_digests: tuple[str, ...]
    cleanup_scheduled_at: datetime | None = None

    def __post_init__(self) -> None:
        identity = _snapshot_identity(self.identity)
        blocked_at = _datetime(self.blocked_at, "blocked_at")
        candidates = _digests(self.cleanup_candidate_digests, "cleanup_candidate_digests")
        retained = _digests(self.retained_digests, "retained_digests")
        scheduled = (
            None
            if self.cleanup_scheduled_at is None
            else _datetime(self.cleanup_scheduled_at, "cleanup_scheduled_at")
        )
        if scheduled is not None and scheduled < blocked_at:
            raise ValueError("cleanup_scheduled_at must not precede blocked_at")
        if set(candidates) & set(retained):
            raise ValueError("cleanup candidates must not contain retained digests")
        object.__setattr__(self, "identity", identity)
        object.__setattr__(self, "blocked_at", blocked_at)
        object.__setattr__(self, "cleanup_candidate_digests", candidates)
        object.__setattr__(self, "retained_digests", retained)
        object.__setattr__(self, "cleanup_scheduled_at", scheduled)


def _snapshot_identity(value: object) -> ReleaseIdentity:
    if type(value) is not ReleaseIdentity:
        raise TypeError("identity must be a ReleaseIdentity")
    return replace(value)


def _snapshot_fact(value: object) -> RevocationFact:
    if type(value) is not RevocationFact:
        raise TypeError("facts must contain exact RevocationFact values")
    return replace(value)


def _snapshot_plan(value: object) -> DeletionPlan:
    if type(value) is not DeletionPlan:
        raise TypeError("plan must be a DeletionPlan")
    return replace(value)


def is_revoked(scope: CallerScope, subject_digest: str, facts: tuple[RevocationFact, ...]) -> bool:
    caller = _scope(scope)
    subject = _digest(subject_digest, "subject_digest")
    if type(facts) is not tuple:
        raise TypeError("facts must be an exact tuple")
    normalized = tuple(_snapshot_fact(fact) for fact in facts)
    return any(
        fact.scope.key == caller.key and fact.subject_digest == subject for fact in normalized
    )


def _fact_mapping(fact: RevocationFact) -> dict[str, object]:
    return {
        "scope": {"tenant_id": fact.scope.tenant_id, "caller_id": fact.scope.caller_id},
        "revocation_id": fact.revocation_id,
        "subject_digest": fact.subject_digest,
        "reason": fact.reason,
        "evidence_ref": fact.evidence_ref,
        "recorded_at": fact.recorded_at.isoformat().replace("+00:00", "Z"),
        "sequence": fact.sequence,
    }


def revocation_reference(facts: tuple[RevocationFact, ...]) -> RevocationFactReference | None:
    if type(facts) is not tuple:
        raise TypeError("facts must be an exact tuple")
    if not facts:
        return None
    normalized = tuple(_snapshot_fact(fact) for fact in facts)
    ordered = sorted(normalized, key=lambda fact: fact.sequence)
    if len({fact.revocation_id for fact in ordered}) != len(ordered):
        raise ValueError("revocation_id values must be unique")
    if len({fact.sequence for fact in ordered}) != len(ordered):
        raise ValueError("sequence values must be unique")
    watermark = ordered[-1].sequence
    payload = [_fact_mapping(fact) for fact in ordered]
    return RevocationFactReference(
        f"skill-revocation-index:{watermark}",
        "sha256:" + sha256_digest(payload),
        watermark,
    )


def plan_deletion(
    release: PublishedRelease | DeprecatedRelease,
    *,
    blocked_at: datetime,
    artifact_digests: tuple[str, ...],
    retained_digests: tuple[str, ...],
) -> DeletionPlan:
    if type(release) not in {PublishedRelease, DeprecatedRelease}:
        raise TypeError("release must be an exact PublishedRelease or DeprecatedRelease")
    identity = _snapshot_identity(release.identity)
    artifacts = _digests(artifact_digests, "artifact_digests")
    retained = _digests(retained_digests, "retained_digests")
    retained_set = set(retained)
    candidates = tuple(digest for digest in artifacts if digest not in retained_set)
    return DeletionPlan(identity, blocked_at, candidates, retained)


def blocks_new_resolution(plan: DeletionPlan, *, at: datetime) -> bool:
    normalized = _snapshot_plan(plan)
    instant = _datetime(at, "at")
    return instant >= normalized.blocked_at


def schedule_cleanup(
    plan: DeletionPlan,
    *,
    at: datetime,
    latest_retained_digests: tuple[str, ...] | None = None,
) -> DeletionPlan:
    normalized = _snapshot_plan(plan)
    scheduled = _datetime(at, "at")
    if scheduled < normalized.blocked_at:
        raise ValueError("at must not precede blocked_at")
    if latest_retained_digests is None:
        candidates = normalized.cleanup_candidate_digests
        retained = normalized.retained_digests
    else:
        latest = _digests(latest_retained_digests, "latest_retained_digests")
        retained = _digests(normalized.retained_digests + latest, "retained_digests")
        universe = _digests(
            normalized.cleanup_candidate_digests + normalized.retained_digests, "artifacts"
        )
        retained_set = set(retained)
        candidates = tuple(digest for digest in universe if digest not in retained_set)
    return DeletionPlan(
        normalized.identity,
        normalized.blocked_at,
        candidates,
        retained,
        scheduled,
    )
