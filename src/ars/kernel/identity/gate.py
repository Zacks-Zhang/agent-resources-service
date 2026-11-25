"""Task entry authorization ordering around policy, fence, and owner lookup."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from itertools import pairwise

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
from .models import ActorContext, ActorSource, VerifiedActor
from .policies import PolicyUnavailable, VerifiedPolicySnapshot, require_policy
from .primitives import (
    Agent,
    AuthenticatedCaller,
    DelegationEntry,
    EndUser,
    SessionIdentity,
)

__all__ = ["TaskEntryAuthorizer"]


def _current_time(value: datetime | None) -> datetime:
    return aware_utc(datetime.now(UTC) if value is None else value, "now")


def _valid_text(value: object) -> bool:
    return isinstance(value, str) and bool(value) and value.strip() == value and "\x00" not in value


def _valid_digest(value: str, field: str) -> bool:
    try:
        ensure_digest(value, field)
    except ValueError:
        return False
    return True


def _valid_delegation_chain(context: ActorContext) -> bool:
    if not context.delegation_chain:
        return True
    if context.delegation_chain[0].issuer != context.actor_issuer:
        return False
    if context.delegation_chain[-1].subject != context.actor_subject:
        return False
    if len({entry.grant_ref for entry in context.delegation_chain}) != len(
        context.delegation_chain
    ):
        return False
    return all(
        previous.subject == current.issuer
        for previous, current in pairwise(context.delegation_chain)
    )


def _valid_context_semantics(context: ActorContext, source: ActorSource) -> bool:
    if source is ActorSource.CALLER_ONLY:
        return True
    if context.agent is None:
        return False
    if source is ActorSource.CALLER_ASSERTION and context.agent.issuer != context.actor_issuer:
        return False
    return _valid_delegation_chain(context)


def _valid_context_shape(context: ActorContext, source: ActorSource) -> bool:
    children_valid = (
        isinstance(context.end_user, (EndUser, type(None)))
        and isinstance(context.agent, (Agent, type(None)))
        and isinstance(context.session, (SessionIdentity, type(None)))
        and isinstance(context.delegation_chain, tuple)
        and all(isinstance(entry, DelegationEntry) for entry in context.delegation_chain)
    )
    caller_only_valid = False
    if source is ActorSource.CALLER_ONLY:
        caller_only_valid = (
            context.actor_issuer is None
            and context.actor_subject is None
            and context.end_user is None
            and context.agent is None
            and context.session is None
            and not context.delegation_chain
            and context.assertion_audience is None
            and context.assertion_key_id is None
            and context.assertion_key_fingerprint is None
            and context.assertion_scope_digest is None
        )
        return children_valid and caller_only_valid
    common = (
        _valid_text(context.authenticated_client_id)
        and _valid_text(context.actor_issuer)
        and _valid_text(context.actor_subject)
        and isinstance(context.session, SessionIdentity)
        and isinstance(context.actor_context_not_after, datetime)
        and _valid_text(context.assertion_audience)
        and _valid_text(context.assertion_key_id)
        and _valid_text(context.assertion_key_fingerprint)
        and _valid_text(context.assertion_scope_digest)
    )
    digests_valid = _valid_digest(
        context.assertion_key_fingerprint or "", "assertion_key_fingerprint"
    ) and _valid_digest(context.assertion_scope_digest or "", "assertion_scope_digest")
    if source is ActorSource.CALLER_ASSERTION:
        context_valid = context.end_user is not None and context.agent is not None
    elif source is ActorSource.ARS_DELEGATION_TOKEN:
        context_valid = context.end_user is not None
    else:
        context_valid = context.end_user is not None and context.agent is not None
    return children_valid and common and digests_valid and context_valid


def _check_authentication(caller: object, context: object, now: datetime) -> None:
    if not isinstance(caller, AuthenticatedCaller):
        raise AuthenticationRequired()
    if not isinstance(context, ActorContext):
        raise AuthenticationRequired()
    actor_not_after = context.actor_context_not_after
    if actor_not_after is not None and not isinstance(actor_not_after, datetime):
        raise AuthenticationRequired()
    try:
        actor_expired = (
            actor_not_after is not None
            and aware_utc(actor_not_after, "actor_context_not_after") <= now
        )
    except ValueError:
        raise AuthenticationRequired() from None
    if caller.not_after <= now or actor_expired:
        raise AuthenticationRequired()
    if context.authenticated_client_id != caller.client_id:
        raise AuthenticationRequired()
    try:
        source = ActorSource(context.source)
    except ValueError:
        raise AuthenticationRequired() from None
    if not _valid_context_shape(context, source) or not _valid_context_semantics(context, source):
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
        caller = actor.authenticated_caller
        _check_authentication(caller, actor.actor_context, current)
        _require_actor_scope(actor, request)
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
        _check_authentication(
            requirement.caller,
            requirement.actor_context,
            current,
        )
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
