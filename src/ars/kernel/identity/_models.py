from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from ._validation import aware_utc, nonempty, string_tuple
from .models import ActorContext
from .primitives import AuthenticatedCaller

DOMAIN, CONTRACT_SCHEMA_VERSION = b"identity-task-revocation-fence/v1", 1
MAX_AGE_SECONDS = CLOCK_SKEW_SECONDS = 60


class FenceUnavailable(Exception):
    pass


class FenceRejected(Exception):
    pass


@dataclass(frozen=True, slots=True)
class FenceRequirement:
    caller: AuthenticatedCaller
    actor_context: ActorContext
    effective_scopes: tuple[str, ...]
    policy_revision: str
    policy_observed_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "effective_scopes",
            string_tuple(self.effective_scopes, "effective_scopes", require_item=False),
        )
        object.__setattr__(
            self, "policy_revision", nonempty(self.policy_revision, "policy_revision")
        )
        object.__setattr__(
            self, "policy_observed_at", aware_utc(self.policy_observed_at, "policy_observed_at")
        )


@dataclass(frozen=True, slots=True)
class FenceSnapshot:
    tenant_id: str
    caller_id: str
    client_id: str
    contract_schema_version: int
    fence_epoch: int
    last_revocation_id: str | None
    fence_updated_at: datetime
    snapshot_digest: str
    required_facts: tuple[str, ...]
    payload: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class FenceDecision:
    snapshot: FenceSnapshot
