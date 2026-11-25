"""Task entry authorization ordering around policy, fence, and owner lookup."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from ._validation import aware_utc, ensure_digest, scope_set_digest
from .fence import (
    CONTRACT_SCHEMA_VERSION,
    FenceDecision,
    FenceRejected,
    FenceRequirement,
    FenceUnavailable,
)
from .gate_ports import (
    AuthenticationRequired,
    IdentityFencePort,
    TaskAuthorizationDecision,
    TaskAuthorizationNotFound,
    TaskAuthorizationPort,
    TaskAuthorizationQuery,
    TaskAuthorizationRecord,
    TaskAuthorizationUnavailable,
    TaskEntryRequest,
)
from .models import VerifiedActor
from .policies import PolicyUnavailable, VerifiedPolicySnapshot, require_policy

__all__ = ["TaskEntryAuthorizer"]


def _current_time(value: datetime | None) -> datetime:
    return aware_utc(datetime.now(UTC) if value is None else value, "now")


def _check_authentication(requirement: FenceRequirement, now: datetime) -> None:
    if (
        requirement.caller.not_after <= now
        or (
            requirement.actor_context.actor_context_not_after is not None
            and requirement.actor_context.actor_context_not_after <= now
        )
        or requirement.actor_context.authenticated_client_id != requirement.caller.client_id
    ):
        raise AuthenticationRequired()


def _require_actor_scope(actor: VerifiedActor, request: TaskEntryRequest) -> None:
    if not set(request.effective_scopes) <= set(actor.effective_scopes):
        raise PolicyUnavailable()


class TaskEntryAuthorizer:
    """Order Task authorization so task existence is revealed only after fence success."""

    def __init__(
        self,
        task_authorizations: TaskAuthorizationPort,
        identity_fence: IdentityFencePort,
    ) -> None:
        self._task_authorizations = task_authorizations
        self._identity_fence = identity_fence

    async def authorize(
        self,
        actor: VerifiedActor,
        policy: VerifiedPolicySnapshot | None,
        request: TaskEntryRequest,
        *,
        now: datetime | None = None,
    ) -> TaskAuthorizationDecision:
        current = _current_time(now)
        if not isinstance(actor, VerifiedActor):
            raise AuthenticationRequired()
        _require_actor_scope(actor, request)
        caller = actor.authenticated_caller
        requirement = FenceRequirement(
            caller=caller,
            actor_context=actor.actor_context,
            effective_scopes=actor.effective_scopes,
            policy_revision=(
                policy.policy_revision
                if isinstance(policy, VerifiedPolicySnapshot)
                else "unavailable"
            ),
            policy_observed_at=current,
        )
        _check_authentication(requirement, current)
        fence = await self._read_initial_fence(requirement, current)
        require_policy(request, policy, current, caller.tenant_id, caller.caller_id)

        scope_digest = scope_set_digest(request.effective_scopes)
        owner = actor.owner_for(
            request.domain,
            request.provider_config_id,
            request.provider_revision,
            effective_scope_digest=scope_digest,
        )
        owner_digest = actor.owner_digest(**owner.to_mapping())
        if request.task_id is None:
            return TaskAuthorizationDecision(fence, owner_digest, None, request, requirement)

        query = TaskAuthorizationQuery(
            tenant_id=caller.tenant_id,
            caller_id=caller.caller_id,
            workspace_id=actor.workspace_id,
            task_id=request.task_id,
            domain=request.domain,
            provider_config_id=request.provider_config_id,
            provider_revision=request.provider_revision,
            owner_digest=owner_digest,
            effective_scope_digest=scope_digest,
        )
        record = await self._lookup_once(query)
        self._require_record(record, query, current)
        assert record is not None
        return TaskAuthorizationDecision(fence, owner_digest, record.revision, request, requirement)

    async def confirm_before_send(
        self,
        decision: TaskAuthorizationDecision,
        policy: VerifiedPolicySnapshot | None,
        *,
        task_revision: int | None = None,
        now: datetime | None = None,
    ) -> TaskAuthorizationDecision:
        if not isinstance(decision, TaskAuthorizationDecision):
            raise TaskAuthorizationUnavailable()
        current = _current_time(now)
        requirement = decision._requirement
        _check_authentication(requirement, current)
        if not set(decision.request.effective_scopes) <= set(requirement.effective_scopes):
            raise PolicyUnavailable()
        refreshed = replace(
            requirement,
            policy_revision=(
                policy.policy_revision
                if isinstance(policy, VerifiedPolicySnapshot)
                else "unavailable"
            ),
            policy_observed_at=current,
        )
        fence = await self._read_second_fence(refreshed, decision.previous_fence, current)
        require_policy(
            decision.request,
            policy,
            current,
            requirement.caller.tenant_id,
            requirement.caller.caller_id,
        )
        assert policy is not None
        return replace(
            decision,
            previous_fence=fence,
            task_revision=decision.task_revision if task_revision is None else task_revision,
            _requirement=refreshed,
        )

    async def _read_initial_fence(
        self, requirement: FenceRequirement, now: datetime
    ) -> FenceDecision:
        result: FenceDecision | None = None
        unavailable = False
        rejected = False
        try:
            result = await self._identity_fence.get_current(requirement, now=now)
        except FenceRejected:
            rejected = True
        except FenceUnavailable:
            unavailable = True
        except Exception:
            unavailable = True
        if rejected:
            raise AuthenticationRequired()
        if unavailable or result is None:
            raise TaskAuthorizationUnavailable()
        self._validate_fence(result, requirement)
        return result

    async def _read_second_fence(
        self,
        requirement: FenceRequirement,
        previous: FenceDecision,
        now: datetime,
    ) -> FenceDecision:
        result: FenceDecision | None = None
        unavailable = False
        rejected = False
        try:
            result = await self._identity_fence.fresh_second_read(
                requirement,
                previous,
                now=now,
            )
        except FenceRejected:
            rejected = True
        except FenceUnavailable:
            unavailable = True
        except Exception:
            unavailable = True
        if rejected:
            raise AuthenticationRequired()
        if unavailable or result is None:
            raise TaskAuthorizationUnavailable()
        self._validate_fence(result, requirement)
        if result.snapshot.fence_epoch < previous.snapshot.fence_epoch:
            raise TaskAuthorizationUnavailable()
        return result

    def _validate_fence(
        self,
        decision: FenceDecision,
        requirement: FenceRequirement,
    ) -> None:
        if not isinstance(decision, FenceDecision):
            raise TaskAuthorizationUnavailable()
        snapshot = decision.snapshot
        try:
            ensure_digest(snapshot.snapshot_digest, "snapshot_digest")
        except ValueError:
            raise TaskAuthorizationUnavailable() from None
        if (
            snapshot.tenant_id != requirement.caller.tenant_id
            or snapshot.caller_id != requirement.caller.caller_id
            or snapshot.client_id != requirement.caller.client_id
            or snapshot.contract_schema_version != CONTRACT_SCHEMA_VERSION
            or not snapshot.required_facts
            or isinstance(snapshot.fence_epoch, bool)
            or not isinstance(snapshot.fence_epoch, int)
            or snapshot.fence_epoch <= 0
        ):
            raise TaskAuthorizationUnavailable()

    async def _lookup_once(self, query: TaskAuthorizationQuery) -> TaskAuthorizationRecord | None:
        result: TaskAuthorizationRecord | None = None
        unavailable = False
        try:
            result = await self._task_authorizations.lookup(query)
        except Exception:
            unavailable = True
        if unavailable:
            raise TaskAuthorizationUnavailable()
        return result

    def _require_record(
        self,
        record: TaskAuthorizationRecord | None,
        query: TaskAuthorizationQuery,
        now: datetime,
    ) -> None:
        if record is None or not isinstance(record, TaskAuthorizationRecord):
            raise TaskAuthorizationNotFound()
        if (
            record.tenant_id != query.tenant_id
            or record.caller_id != query.caller_id
            or record.workspace_id != query.workspace_id
            or record.domain != query.domain
            or record.provider_config_id != query.provider_config_id
            or record.provider_revision != query.provider_revision
            or record.owner_digest != query.owner_digest
            or record.effective_scope_digest != query.effective_scope_digest
            or record.not_after <= now
        ):
            raise TaskAuthorizationNotFound()
