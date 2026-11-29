"""Verified policy facts consumed by the Task identity gate."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from ._validation import aware_utc, ensure_digest, nonempty, string_tuple
from .gate_ports import TaskAuthorizationUnavailable, TaskEntryRequest

MAX_POLICY_AGE_SECONDS = 60

__all__ = [
    "MAX_POLICY_AGE_SECONDS",
    "PolicyDecision",
    "PolicyUnavailable",
    "VerifiedPolicySnapshot",
    "require_policy",
]


class PolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class PolicyUnavailable(TaskAuthorizationUnavailable):
    pass


@dataclass(frozen=True, slots=True)
class VerifiedPolicySnapshot:
    """A Foundation adapter's authenticated policy fact.

    The adapter owns signature, issuer, audience, and trust validation. This kernel only
    evaluates the verified decision's freshness, revision, action, resource, and scope.
    It deliberately has no raw assertion, token, or request-verification fields.
    """

    tenant_id: str
    caller_id: str
    policy_revision: str
    observed_at: datetime
    not_after: datetime
    action: str
    resource: str
    allowed_scopes: tuple[str, ...]
    decision: PolicyDecision
    verification_digest: str

    def __post_init__(self) -> None:
        nonempty(self.tenant_id, "tenant_id")
        nonempty(self.caller_id, "caller_id")
        nonempty(self.policy_revision, "policy_revision")
        nonempty(self.action, "action")
        nonempty(self.resource, "resource")
        object.__setattr__(
            self,
            "allowed_scopes",
            string_tuple(self.allowed_scopes, "allowed_scopes", require_item=False),
        )
        object.__setattr__(self, "decision", PolicyDecision(self.decision))
        object.__setattr__(self, "observed_at", aware_utc(self.observed_at, "observed_at"))
        object.__setattr__(self, "not_after", aware_utc(self.not_after, "not_after"))
        if self.not_after <= self.observed_at:
            raise ValueError("not_after must be later than observed_at")
        ensure_digest(self.verification_digest, "verification_digest")


def require_policy(
    request: TaskEntryRequest,
    policy: VerifiedPolicySnapshot | None,
    now: datetime,
    tenant_id: str,
    caller_id: str,
) -> None:
    if not isinstance(policy, VerifiedPolicySnapshot):
        raise PolicyUnavailable()
    if (
        policy.tenant_id != tenant_id
        or policy.caller_id != caller_id
        or policy.policy_revision != request.expected_policy_revision
        or policy.action != request.action
        or policy.resource != request.resource
        or policy.decision is not PolicyDecision.ALLOW
        or not set(request.effective_scopes) <= set(policy.allowed_scopes)
        or policy.not_after <= now
        or policy.observed_at > now
        or now - policy.observed_at > timedelta(seconds=MAX_POLICY_AGE_SECONDS)
    ):
        raise PolicyUnavailable()
