from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

from ars.plugin_runtime.trust import TrustDecision

MAX_TRUST_EVIDENCE_SECONDS = 60


class PublishStatus(StrEnum):
    PUBLISHED = "published"
    CONFLICT = "conflict"
    NON_MONOTONIC = "non_monotonic"
    TRUST_DENIED = "trust_denied"
    NOT_LOADED = "not_loaded"


class DrainStatus(StrEnum):
    COMPLETED = "completed"
    OUTCOME_UNKNOWN = "outcome_unknown"


@dataclass(frozen=True, slots=True)
class TrustEvidence:
    decision: TrustDecision
    trust_view_revision: int
    checked_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        if isinstance(self.trust_view_revision, bool) or self.trust_view_revision < 0:
            raise ValueError("trust_view_revision must be non-negative")
        if any(value.tzinfo is None for value in (self.checked_at, self.expires_at)):
            raise ValueError("trust evidence timestamps must be timezone-aware")
        lifetime = self.expires_at - self.checked_at
        if lifetime.total_seconds() <= 0 or lifetime.total_seconds() > MAX_TRUST_EVIDENCE_SECONDS:
            raise ValueError("trust evidence lifetime must be within 60 seconds")

    def current(self, now: datetime) -> bool:
        return self.decision.allowed and self.checked_at <= now < self.expires_at


@dataclass(frozen=True, slots=True)
class RevisionEnvelope[PayloadT]:
    revision_id: int
    artifact_digest: str
    payload: PayloadT
    trust: TrustEvidence

    def __post_init__(self) -> None:
        if isinstance(self.revision_id, bool) or self.revision_id < 1:
            raise ValueError("revision_id must be positive")
        if not self.artifact_digest.startswith("sha256:"):
            raise ValueError("artifact_digest must be sha256")


@dataclass(frozen=True, slots=True)
class HeadDescriptor:
    revision_id: int
    artifact_digest: str


@dataclass(frozen=True, slots=True)
class PublishResult:
    status: PublishStatus
    revision_id: int
    previous_head: int | None

    @property
    def published(self) -> bool:
        return self.status is PublishStatus.PUBLISHED


@dataclass(frozen=True, slots=True)
class DrainResult:
    status: DrainStatus
    revision_id: int
    remaining_leases: int


class TrustGateway(Protocol):
    async def check(
        self,
        *,
        plugin_id: str,
        artifact_digest: str,
        tenant_id: str,
        caller_id: str,
    ) -> TrustEvidence: ...


class AtomicHeadRegistry(Protocol):
    async def head(self, plugin_id: str) -> HeadDescriptor | None: ...

    async def compare_and_swap(
        self,
        plugin_id: str,
        expected_revision: int | None,
        next_head: HeadDescriptor,
    ) -> bool: ...


class RevisionUnavailable(RuntimeError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("The requested provider revision is unavailable")


def utc_now() -> datetime:
    return datetime.now(UTC)
