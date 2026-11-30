from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any


class TrustScopeType(StrEnum):
    SYSTEM = "SYSTEM"
    TENANT = "TENANT"
    CALLER = "CALLER"


class TrustRuntime(StrEnum):
    L1_DECLARATIVE = "L1_DECLARATIVE"
    L2_APKG = "L2_APKG"


class TrustLevel(StrEnum):
    BUILTIN = "BUILTIN"
    REVIEWED_TRUSTED = "REVIEWED_TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class AnchorState(StrEnum):
    STAGED = "STAGED"
    ACTIVE = "ACTIVE"
    RETIRING = "RETIRING"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class DecisionCode(StrEnum):
    TRUSTED = "TRUSTED"
    ENVELOPE_INVALID = "ENVELOPE_INVALID"
    POLICY_UNAVAILABLE = "POLICY_UNAVAILABLE"
    POLICY_INACTIVE = "POLICY_INACTIVE"
    RUNTIME_DENIED = "RUNTIME_DENIED"
    TRUST_LEVEL_DENIED = "TRUST_LEVEL_DENIED"
    SIGNATURE_DENIED = "SIGNATURE_DENIED"
    ARTIFACT_REVOKED = "ARTIFACT_REVOKED"
    POLICY_REVOKED = "POLICY_REVOKED"


class EventStatus(StrEnum):
    APPLIED = "APPLIED"
    DUPLICATE = "DUPLICATE"
    STALE = "STALE"
    GAP = "GAP"
    INTEGRITY_CONFLICT = "INTEGRITY_CONFLICT"
    INVALID = "INVALID"


@dataclass(frozen=True, slots=True, init=False)
class TrustScope:
    scope_type: TrustScopeType
    scope_id: str

    def __init__(self, scope_type: TrustScopeType | str, scope_id: str) -> None:
        if not isinstance(scope_id, str) or not scope_id:
            raise ValueError("scope_id must be a non-empty string")
        object.__setattr__(self, "scope_type", TrustScopeType(scope_type))
        object.__setattr__(self, "scope_id", scope_id)

    @property
    def key(self) -> tuple[str, str]:
        return self.scope_type.value, self.scope_id

    def canonical_for_owner(self, owner_tenant_id: str) -> bool:
        if self.scope_type is TrustScopeType.SYSTEM:
            return self.scope_id == "SYSTEM" and owner_tenant_id == "SYSTEM"
        if self.scope_type is TrustScopeType.TENANT:
            return self.scope_id == owner_tenant_id
        return bool(owner_tenant_id)


@dataclass(frozen=True, slots=True)
class ArtifactSignature:
    anchor_id: str
    algorithm: str

    def __post_init__(self) -> None:
        if not isinstance(self.anchor_id, str) or not self.anchor_id:
            raise ValueError("anchor_id must be a non-empty string")
        if not isinstance(self.algorithm, str) or not self.algorithm:
            raise ValueError("algorithm must be a non-empty string")


@dataclass(frozen=True, slots=True, init=False)
class EvaluationContext:
    tenant_id: str
    caller_id: str
    trust_level: TrustLevel
    now: datetime

    def __init__(
        self,
        tenant_id: str,
        caller_id: str,
        trust_level: TrustLevel | str,
        now: datetime,
    ) -> None:
        if not tenant_id or not caller_id:
            raise ValueError("evaluation identities must be non-empty")
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        object.__setattr__(self, "tenant_id", tenant_id)
        object.__setattr__(self, "caller_id", caller_id)
        object.__setattr__(self, "trust_level", TrustLevel(trust_level))
        object.__setattr__(self, "now", now)

    @property
    def scopes(self) -> tuple[TrustScope, ...]:
        return (
            TrustScope("SYSTEM", "SYSTEM"),
            TrustScope("TENANT", self.tenant_id),
            TrustScope("CALLER", self.caller_id),
        )


@dataclass(frozen=True, slots=True)
class TrustDecision:
    allowed: bool
    code: DecisionCode
    reason: str
    matched_anchor_ids: tuple[str, ...] = ()
    policy_digests: tuple[str, ...] = ()

    @classmethod
    def trusted(
        cls,
        anchor_ids: tuple[str, ...],
        policy_digests: tuple[str, ...] = (),
    ) -> TrustDecision:
        return cls(True, DecisionCode.TRUSTED, "trusted", anchor_ids, policy_digests)

    @classmethod
    def denied(
        cls,
        code: DecisionCode,
        reason: str,
        policy_digests: tuple[str, ...] = (),
    ) -> TrustDecision:
        return cls(False, code, reason, (), policy_digests)


@dataclass(frozen=True, slots=True)
class DecisionCacheKey:
    tenant_id: str
    caller_id: str
    plugin_id: str
    artifact_digest: str
    signer_anchor_ids: tuple[str, ...]
    signature_evidence: tuple[tuple[str, str], ...]
    trust_level: str
    runtime: str
    policy_digests: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AcceptedTrustView:
    view_revision: int
    revocations: tuple[dict[str, Any], ...]
    payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class EventResult:
    status: EventStatus
    expected: int | None = None
    reason: str = ""


@dataclass(frozen=True, slots=True)
class MutationMetadata:
    request_id: str
    actor_id: str
    occurred_at: datetime
    tenant_id: str | None = None
    evidence_ref: str | None = None

    def __post_init__(self) -> None:
        if not self.request_id or not self.actor_id:
            raise ValueError("mutation identities must be non-empty")
        if self.occurred_at.tzinfo is None or self.occurred_at.utcoffset() is None:
            raise ValueError("occurred_at must be timezone-aware")


@dataclass(frozen=True, slots=True)
class MutationResult:
    request_id: str
    event_id: str
    view_revision: int
    trust_seq: int
    replayed: bool = False
