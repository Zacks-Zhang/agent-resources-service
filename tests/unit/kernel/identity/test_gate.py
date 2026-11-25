from __future__ import annotations

import hashlib
from dataclasses import dataclass, fields, replace
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import TypedDict, Unpack, cast

import pytest

from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.fence import (
    FenceDecision,
    FenceRejected,
    FenceRequirement,
    FenceSnapshot,
    FenceUnavailable,
)
from ars.kernel.identity.gate import TaskEntryAuthorizer
from ars.kernel.identity.gate_ports import (
    AuthenticationRequired,
    TaskAuthorizationDecision,
    TaskAuthorizationNotFound,
    TaskAuthorizationQuery,
    TaskAuthorizationRecord,
    TaskAuthorizationUnavailable,
    TaskEntryRequest,
)
from ars.kernel.identity.models import (
    ActorContext,
    ActorSource,
    ActorVerificationEvidence,
    VerifiedActor,
)
from ars.kernel.identity.policies import (
    PolicyDecision,
    PolicyUnavailable,
    VerifiedPolicySnapshot,
)
from ars.kernel.identity.primitives import (
    Agent,
    AuthenticatedCaller,
    DelegationEntry,
    EndUser,
    SessionIdentity,
)

NOW = datetime(2026, 11, 25, 8, 0, tzinfo=UTC)
TENANT_ID = "tenant-one"
CALLER_ID = "caller-one"
CLIENT_ID = "client-one"
WORKSPACE_ID = "workspace-one"
DOMAIN = "mcp"
PROVIDER_ID = "provider-one"
PROVIDER_REVISION = "revision-seven"
ACTION = "mcp.task.get"
RESOURCE = "task:public-one"
READ_SCOPE = "resources:read"
WRITE_SCOPE = "resources:write"
SECRET = "SECRET-SENTINEL-DO-NOT-REFLECT"
TASK_REVISION = 7
SECOND_EPOCH = 2
CONFIRMED_TASK_REVISION = 2
EXPECTED_OWNER_VARIANTS = 3
HTTP_UNAUTHORIZED = 401


def digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def delegation(
    *,
    grant_ref: str = "grant-one",
    issuer: str = "https://actor.example.test",
    subject: str = "subject-one",
    scope_digest: str | None = None,
) -> DelegationEntry:
    return DelegationEntry(
        grant_ref=grant_ref,
        issuer=issuer,
        subject=subject,
        audience="https://ars.example.test",
        scope_digest=scope_digest or scope_set_digest([READ_SCOPE]),
        expires_at=NOW + timedelta(hours=1),
    )


def continuous_chain() -> tuple[DelegationEntry, ...]:
    return (
        delegation(
            grant_ref="grant-one",
            subject="subject-middle",
        ),
        delegation(
            grant_ref="grant-two",
            issuer="subject-middle",
            subject="subject-final",
        ),
    )


class ActorOptions(TypedDict, total=False):
    key_id: str
    key_fingerprint: str | None
    session_epoch: str
    chain: tuple[DelegationEntry, ...] | None
    actor_subject: str
    agent_issuer: str
    caller_not_after: datetime
    actor_not_after: datetime | None


def actor(**options: Unpack[ActorOptions]) -> VerifiedActor:
    key_id = options.get("key_id", "key-one")
    key_fingerprint = options.get("key_fingerprint")
    session_epoch = options.get("session_epoch", "epoch-one")
    chain = options.get("chain")
    actor_subject = options.get("actor_subject", "subject-one")
    agent_issuer = options.get("agent_issuer", "https://actor.example.test")
    caller_not_after = options.get("caller_not_after", NOW + timedelta(hours=1))
    actor_not_after = options.get("actor_not_after", NOW + timedelta(minutes=30))
    caller = AuthenticatedCaller(
        tenant_id=TENANT_ID,
        caller_id=CALLER_ID,
        client_id=CLIENT_ID,
        scopes=(READ_SCOPE, WRITE_SCOPE),
        credential_generation_digest=digest("credential-generation-v1"),
        not_after=caller_not_after,
    )
    context = ActorContext(
        source=ActorSource.CALLER_ASSERTION,
        actor_issuer="https://actor.example.test",
        actor_subject=actor_subject,
        authenticated_client_id=CLIENT_ID,
        end_user=EndUser("https://users.example.test", "user-one"),
        agent=Agent(agent_issuer, "agent-one"),
        session=SessionIdentity("https://sessions.example.test", "session-one", session_epoch),
        delegation_chain=chain if chain is not None else (delegation(),),
        assertion_audience="https://ars.example.test",
        assertion_key_id=key_id,
        assertion_key_fingerprint=key_fingerprint or digest("assertion-key-v1"),
        assertion_scope_digest=scope_set_digest([READ_SCOPE]),
        actor_context_not_after=actor_not_after,
    )
    evidence = ActorVerificationEvidence(
        verified_at=NOW - timedelta(seconds=1),
        observed_at=NOW - timedelta(seconds=2),
        assertion_jti_digest=digest("assertion-jti"),
        access_token_jti_digest=digest("access-token-jti"),
        introspection_observed_at=None,
        introspection_fingerprint=None,
        verification_library_version="joserfc-test",
        instance_id="instance-one",
        request_id="request-one",
    )
    return VerifiedActor(
        authenticated_caller=caller,
        workspace_id=WORKSPACE_ID,
        actor_context=context,
        evidence=evidence,
        effective_scopes=(READ_SCOPE,),
    )


def caller_only_actor() -> VerifiedActor:
    verified_actor = actor()
    context = ActorContext(
        source=ActorSource.CALLER_ONLY,
        actor_issuer=None,
        actor_subject=None,
        authenticated_client_id=verified_actor.authenticated_caller.client_id,
        end_user=None,
        agent=None,
        session=None,
        delegation_chain=(),
        assertion_audience=None,
        assertion_key_id=None,
        assertion_key_fingerprint=None,
        assertion_scope_digest=None,
        actor_context_not_after=verified_actor.authenticated_caller.not_after,
    )
    return replace(verified_actor, actor_context=context)


class PolicyOptions(TypedDict, total=False):
    revision: str
    decision: PolicyDecision
    action: str
    resource: str
    allowed_scopes: tuple[str, ...]
    observed_at: datetime
    not_after: datetime


def policy(
    verified_actor: VerifiedActor, **options: Unpack[PolicyOptions]
) -> VerifiedPolicySnapshot:
    revision = options.get("revision", "policy-one")
    return VerifiedPolicySnapshot(
        tenant_id=verified_actor.authenticated_caller.tenant_id,
        caller_id=verified_actor.authenticated_caller.caller_id,
        policy_revision=revision,
        action=options.get("action", ACTION),
        resource=options.get("resource", RESOURCE),
        allowed_scopes=options.get("allowed_scopes", (READ_SCOPE, WRITE_SCOPE)),
        decision=options.get("decision", PolicyDecision.ALLOW),
        observed_at=options.get("observed_at", NOW - timedelta(seconds=1)),
        not_after=options.get("not_after", NOW + timedelta(minutes=5)),
        verification_digest=digest(f"policy-verification-{revision}"),
    )


def request(*, task_id: str | None = "public-task-one") -> TaskEntryRequest:
    return TaskEntryRequest(
        action=ACTION,
        resource=RESOURCE,
        effective_scopes=(READ_SCOPE,),
        expected_policy_revision="policy-one",
        domain=DOMAIN,
        provider_config_id=PROVIDER_ID,
        provider_revision=PROVIDER_REVISION,
        task_id=task_id,
    )


def record_for(
    verified_actor: VerifiedActor,
    entry_request: TaskEntryRequest,
    *,
    revision: int = 7,
    not_after: datetime = NOW + timedelta(minutes=10),
) -> TaskAuthorizationRecord:
    owner = verified_actor.owner_for(
        entry_request.domain,
        entry_request.provider_config_id,
        entry_request.provider_revision,
        effective_scope_digest=scope_set_digest(entry_request.effective_scopes),
    )
    return TaskAuthorizationRecord(
        tenant_id=TENANT_ID,
        caller_id=CALLER_ID,
        workspace_id=WORKSPACE_ID,
        domain=entry_request.domain,
        provider_config_id=entry_request.provider_config_id,
        provider_revision=entry_request.provider_revision,
        owner_digest=verified_actor.owner_digest(**owner.to_mapping()),
        effective_scope_digest=scope_set_digest(entry_request.effective_scopes),
        not_after=not_after,
        revision=revision,
    )


def fence_decision(
    requirement: FenceRequirement,
    now: datetime,
    epoch: int = 1,
    *,
    snapshot_digest: str | None = None,
) -> FenceDecision:
    return FenceDecision(
        FenceSnapshot(
            tenant_id=requirement.caller.tenant_id,
            caller_id=requirement.caller.caller_id,
            client_id=requirement.caller.client_id,
            contract_schema_version=1,
            fence_epoch=epoch,
            last_revocation_id=None,
            fence_updated_at=now - timedelta(minutes=1),
            snapshot_digest=snapshot_digest or digest(f"snapshot-{epoch}"),
            required_facts=(f"client:{requirement.caller.client_id}",),
            payload=MappingProxyType({}),
        )
    )


class FenceSpy:
    def __init__(
        self,
        *,
        first_error: BaseException | None = None,
        first_epoch: int = 1,
        first_digest: str | None = None,
        second_error: BaseException | None = None,
        second_epoch: int = 2,
    ) -> None:
        self.first_error = first_error
        self.first_epoch = first_epoch
        self.first_digest = first_digest
        self.second_error = second_error
        self.second_epoch = second_epoch
        self.current_calls: list[tuple[FenceRequirement, datetime]] = []
        self.second_calls: list[tuple[FenceRequirement, FenceDecision, datetime]] = []

    async def get_current(
        self, requirement: FenceRequirement, *, now: datetime | None = None
    ) -> FenceDecision:
        selected = now or NOW
        self.current_calls.append((requirement, selected))
        if self.first_error is not None:
            raise self.first_error
        return fence_decision(
            requirement,
            selected,
            self.first_epoch,
            snapshot_digest=self.first_digest,
        )

    async def fresh_second_read(
        self,
        requirement: FenceRequirement,
        previous: FenceDecision,
        *,
        now: datetime | None = None,
    ) -> FenceDecision:
        selected = now or NOW
        self.second_calls.append((requirement, previous, selected))
        if self.second_error is not None:
            raise self.second_error
        result = fence_decision(requirement, selected, self.second_epoch)
        return result


class WrongFenceResultSpy:
    def __init__(self) -> None:
        self.current_calls = 0

    async def get_current(
        self, requirement: FenceRequirement, *, now: datetime | None = None
    ) -> FenceDecision:
        self.current_calls += 1
        return cast(FenceDecision, object())

    async def fresh_second_read(
        self,
        requirement: FenceRequirement,
        previous: FenceDecision,
        *,
        now: datetime | None = None,
    ) -> FenceDecision:
        raise AssertionError("initial fence should fail before the second read")


class LookupSpy:
    def __init__(
        self,
        result: TaskAuthorizationRecord | None,
        *,
        error: BaseException | None = None,
    ) -> None:
        self.result = result
        self.error = error
        self.queries: list[TaskAuthorizationQuery] = []

    async def lookup(self, query: TaskAuthorizationQuery) -> TaskAuthorizationRecord | None:
        self.queries.append(query)
        if self.error is not None:
            raise self.error
        return self.result


@dataclass(frozen=True, slots=True)
class GateSpies:
    fence: FenceSpy
    lookup: LookupSpy
    now: datetime = NOW


async def authorize(
    verified_actor: VerifiedActor,
    verified_policy: VerifiedPolicySnapshot | None,
    entry_request: TaskEntryRequest,
    spies: GateSpies,
) -> TaskAuthorizationDecision:
    return await TaskEntryAuthorizer(spies.lookup, spies.fence).authorize(
        verified_actor,
        verified_policy,
        entry_request,
        now=spies.now,
    )


@pytest.mark.asyncio
async def test_authentication_finishes_before_any_policy_fence_or_lookup() -> None:
    expired_actor = actor(caller_not_after=NOW)
    fence = FenceSpy()
    lookup = LookupSpy(record_for(actor(), request()))
    with pytest.raises(AuthenticationRequired):
        await authorize(expired_actor, None, request(), GateSpies(fence, lookup))
    assert fence.current_calls == []
    assert fence.second_calls == []
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_unverified_actor_type_is_rejected_before_fence_or_lookup() -> None:
    fence = FenceSpy()
    lookup = LookupSpy(None)
    with pytest.raises(AuthenticationRequired):
        await authorize(
            cast(VerifiedActor, object()),
            None,
            request(),
            GateSpies(fence, lookup),
        )
    assert fence.current_calls == []
    assert fence.second_calls == []
    assert lookup.queries == []


@pytest.mark.parametrize("expiry", ["caller", "actor_context"])
@pytest.mark.asyncio
async def test_expired_authentication_precedes_scope_escalation(expiry: str) -> None:
    verified_actor = (
        actor(caller_not_after=NOW) if expiry == "caller" else actor(actor_not_after=NOW)
    )
    escalated = replace(
        request(),
        effective_scopes=(READ_SCOPE, WRITE_SCOPE),
    )
    fence = FenceSpy()
    lookup = LookupSpy(None)
    upstream_calls = 0
    with pytest.raises(AuthenticationRequired) as caught:
        await authorize(
            verified_actor,
            policy(verified_actor, allowed_scopes=(READ_SCOPE, WRITE_SCOPE)),
            escalated,
            GateSpies(fence, lookup),
        )
    assert caught.value.status_code == HTTP_UNAUTHORIZED
    assert fence.current_calls == []
    assert fence.second_calls == []
    assert lookup.queries == []
    assert upstream_calls == 0


@pytest.mark.parametrize(
    "bad_context",
    [
        replace(actor().actor_context, assertion_key_id=None),
        replace(actor().actor_context, assertion_key_fingerprint="not-a-digest"),
        replace(actor().actor_context, source=ActorSource.CALLER_ONLY),
        replace(actor().actor_context, source=cast(ActorSource, "UNKNOWN")),
        replace(actor().actor_context, actor_context_not_after=cast(datetime, "invalid")),
    ],
)
@pytest.mark.asyncio
async def test_invalid_actor_context_shape_precedes_scope_escalation(
    bad_context: ActorContext,
) -> None:
    invalid_actor = replace(actor(), actor_context=bad_context)
    escalated = replace(
        request(),
        effective_scopes=(READ_SCOPE, WRITE_SCOPE),
    )
    fence = FenceSpy()
    lookup = LookupSpy(None)
    with pytest.raises(AuthenticationRequired) as caught:
        await authorize(
            invalid_actor,
            policy(invalid_actor, allowed_scopes=(READ_SCOPE, WRITE_SCOPE)),
            escalated,
            GateSpies(fence, lookup),
        )
    assert caught.value.status_code == HTTP_UNAUTHORIZED
    assert fence.current_calls == []
    assert lookup.queries == []


@pytest.mark.parametrize(
    "malformed_actor",
    [
        replace(
            actor(),
            authenticated_caller=cast(AuthenticatedCaller, object()),
        ),
        replace(actor(), actor_context=cast(ActorContext, object())),
        replace(
            actor(),
            actor_context=replace(
                actor().actor_context,
                authenticated_client_id="client-other",
            ),
        ),
        replace(
            actor(),
            actor_context=replace(
                actor().actor_context,
                actor_context_not_after=datetime(2026, 11, 25, 8, 0),
            ),
        ),
    ],
)
@pytest.mark.asyncio
async def test_caller_context_and_client_failures_precede_scope_escalation(
    malformed_actor: VerifiedActor,
) -> None:
    escalated = replace(
        request(),
        effective_scopes=(READ_SCOPE, WRITE_SCOPE),
    )
    fence = FenceSpy()
    lookup = LookupSpy(None)
    valid_policy = policy(actor(), allowed_scopes=(READ_SCOPE, WRITE_SCOPE))
    with pytest.raises(AuthenticationRequired) as caught:
        await authorize(
            malformed_actor,
            valid_policy,
            escalated,
            GateSpies(fence, lookup),
        )
    assert caught.value.status_code == HTTP_UNAUTHORIZED
    assert fence.current_calls == []
    assert lookup.queries == []


@pytest.mark.parametrize(
    "invalid_actor",
    [
        actor(agent_issuer="https://other-agent-issuer.example"),
        replace(
            actor(),
            actor_context=replace(actor().actor_context, agent=None),
        ),
        replace(
            actor(),
            actor_context=replace(
                actor().actor_context,
                source=ActorSource.ARS_DELEGATION_TOKEN,
                agent=None,
            ),
        ),
        actor(
            actor_subject="subject-final",
            chain=(
                replace(continuous_chain()[0], issuer="https://other-issuer.example"),
                continuous_chain()[1],
            ),
        ),
        actor(
            actor_subject="subject-final",
            chain=(
                continuous_chain()[0],
                replace(continuous_chain()[1], issuer="subject-disconnected"),
            ),
        ),
        actor(
            actor_subject="subject-final",
            chain=(
                continuous_chain()[0],
                replace(continuous_chain()[1], subject="subject-other"),
            ),
        ),
        actor(
            actor_subject="subject-final",
            chain=(
                replace(continuous_chain()[0], grant_ref="duplicate-grant"),
                replace(continuous_chain()[1], grant_ref="duplicate-grant"),
            ),
        ),
    ],
)
@pytest.mark.asyncio
async def test_actor_bound_semantics_precede_scope_fence_and_lookup(
    invalid_actor: VerifiedActor,
) -> None:
    escalated = replace(request(), effective_scopes=(READ_SCOPE, WRITE_SCOPE))
    fence = FenceSpy()
    lookup = LookupSpy(None)
    upstream_calls = 0
    with pytest.raises(AuthenticationRequired) as caught:
        await authorize(
            invalid_actor,
            policy(actor(), allowed_scopes=(READ_SCOPE, WRITE_SCOPE)),
            escalated,
            GateSpies(fence, lookup),
        )
    assert caught.value.status_code == HTTP_UNAUTHORIZED
    assert fence.current_calls == []
    assert fence.second_calls == []
    assert lookup.queries == []
    assert upstream_calls == 0


@pytest.mark.asyncio
async def test_continuous_actor_delegation_chain_reaches_the_fence() -> None:
    legal_actor = actor(
        actor_subject="subject-final",
        chain=continuous_chain(),
    )
    fence = FenceSpy()
    lookup = LookupSpy(None)
    decision = await authorize(
        legal_actor,
        policy(legal_actor),
        request(task_id=None),
        GateSpies(fence, lookup),
    )
    assert decision.task_revision is None
    assert len(fence.current_calls) == 1
    requirement = fence.current_calls[0][0]
    assert requirement.actor_context.delegation_chain == continuous_chain()
    assert lookup.queries == []


@pytest.mark.parametrize(
    "verified_actor",
    [
        caller_only_actor(),
        actor(chain=()),
        replace(
            actor(),
            actor_context=replace(
                actor().actor_context,
                source=ActorSource.ARS_DELEGATION_TOKEN,
            ),
        ),
        replace(
            actor(),
            actor_context=replace(
                actor().actor_context,
                source=ActorSource.SERVER_SESSION,
            ),
        ),
    ],
)
@pytest.mark.asyncio
async def test_structurally_valid_actor_sources_reach_the_fence(
    verified_actor: VerifiedActor,
) -> None:
    fence = FenceSpy()
    lookup = LookupSpy(None)
    decision = await authorize(
        verified_actor,
        policy(verified_actor),
        request(task_id=None),
        GateSpies(fence, lookup),
    )
    assert len(fence.current_calls) == 1
    assert fence.current_calls[0][0].actor_context.source is verified_actor.actor_context.source
    assert decision.task_revision is None
    assert lookup.queries == []


@pytest.mark.parametrize(
    "bad_policy",
    [
        None,
        replace(policy(actor()), observed_at=NOW - timedelta(seconds=61)),
        replace(policy(actor()), not_after=NOW),
        replace(policy(actor()), policy_revision="policy-other"),
        replace(policy(actor()), decision=PolicyDecision.DENY),
        replace(policy(actor()), action="mcp.task.cancel"),
        replace(policy(actor()), resource="task:other"),
        replace(policy(actor()), allowed_scopes=(WRITE_SCOPE,)),
    ],
)
@pytest.mark.asyncio
async def test_unavailable_or_denied_policy_stops_after_fence_and_before_lookup(
    bad_policy: VerifiedPolicySnapshot | None,
) -> None:
    verified_actor = actor()
    fence = FenceSpy()
    lookup = LookupSpy(record_for(verified_actor, request()))
    upstream_calls = 0
    with pytest.raises(PolicyUnavailable):
        await authorize(verified_actor, bad_policy, request(), GateSpies(fence, lookup))
    assert len(fence.current_calls) == 1
    assert fence.second_calls == []
    assert lookup.queries == []
    assert upstream_calls == 0


@pytest.mark.asyncio
async def test_actor_scope_escalation_stops_before_owner_fence_and_lookup() -> None:
    verified_actor = actor()
    escalated = replace(request(), effective_scopes=(READ_SCOPE, WRITE_SCOPE))
    fence = FenceSpy()
    lookup = LookupSpy(None)
    with pytest.raises(PolicyUnavailable):
        await authorize(
            verified_actor,
            policy(verified_actor, allowed_scopes=(READ_SCOPE, WRITE_SCOPE)),
            escalated,
            GateSpies(fence, lookup),
        )
    assert fence.current_calls == []
    assert fence.second_calls == []
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_primary_rejection_is_not_masked_by_stale_policy() -> None:
    verified_actor = actor()
    stale = policy(verified_actor, observed_at=NOW - timedelta(seconds=61))
    fence = FenceSpy(first_error=FenceRejected())
    lookup = LookupSpy(None)
    with pytest.raises(AuthenticationRequired):
        await authorize(verified_actor, stale, request(), GateSpies(fence, lookup))
    assert len(fence.current_calls) == 1
    assert lookup.queries == []


@pytest.mark.parametrize(
    ("fence_error", "expected"),
    [
        (FenceUnavailable(), TaskAuthorizationUnavailable),
        (FenceRejected(), AuthenticationRequired),
        (RuntimeError(SECRET), TaskAuthorizationUnavailable),
    ],
)
@pytest.mark.asyncio
async def test_fence_failure_stops_before_lookup(
    fence_error: BaseException,
    expected: type[Exception],
) -> None:
    verified_actor = actor()
    fence = FenceSpy(first_error=fence_error)
    lookup = LookupSpy(record_for(verified_actor, request()))
    upstream_calls = 0
    with pytest.raises(expected) as caught:
        await authorize(
            verified_actor,
            policy(verified_actor),
            request(),
            GateSpies(fence, lookup),
        )
    assert lookup.queries == []
    assert upstream_calls == 0
    assert SECRET not in str(caught.value)
    assert SECRET not in repr(caught.value)


@pytest.mark.asyncio
async def test_wrong_fence_result_type_is_unavailable_before_lookup() -> None:
    verified_actor = actor()
    fence = WrongFenceResultSpy()
    lookup = LookupSpy(record_for(verified_actor, request()))
    with pytest.raises(TaskAuthorizationUnavailable):
        await TaskEntryAuthorizer(lookup, fence).authorize(
            verified_actor,
            policy(verified_actor),
            request(),
            now=NOW,
        )
    assert fence.current_calls == 1
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_invalid_fence_digest_is_unavailable_before_lookup() -> None:
    verified_actor = actor()
    fence = FenceSpy(first_digest="not-a-digest")
    lookup = LookupSpy(record_for(verified_actor, request()))
    with pytest.raises(TaskAuthorizationUnavailable):
        await authorize(
            verified_actor,
            policy(verified_actor),
            request(),
            GateSpies(fence, lookup),
        )
    assert len(fence.current_calls) == 1
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_lookup_runs_once_only_after_a_fresh_fence() -> None:
    verified_actor = actor()
    entry_request = request()
    expected = record_for(verified_actor, entry_request)
    fence = FenceSpy()
    lookup = LookupSpy(expected)
    decision = await authorize(
        verified_actor,
        policy(verified_actor),
        entry_request,
        GateSpies(fence, lookup),
    )
    assert len(fence.current_calls) == 1
    requirement, selected_now = fence.current_calls[0]
    assert selected_now == NOW
    assert requirement.actor_context == verified_actor.actor_context
    assert requirement.effective_scopes == verified_actor.effective_scopes
    assert requirement.policy_revision == "policy-one"
    assert len(lookup.queries) == 1
    assert lookup.queries[0].owner_digest == expected.owner_digest
    assert lookup.queries[0].effective_scope_digest == expected.effective_scope_digest
    assert decision.previous_fence.snapshot.fence_epoch == 1
    assert decision.owner_digest == expected.owner_digest
    assert decision.task_revision == expected.revision


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tenant_id", "tenant-other"),
        ("caller_id", "caller-other"),
        ("workspace_id", "workspace-other"),
        ("domain", "model"),
        ("provider_config_id", "provider-other"),
        ("provider_revision", "revision-other"),
        ("owner_digest", digest("other-owner")),
        ("effective_scope_digest", digest("other-scope")),
        ("not_after", NOW),
    ],
)
@pytest.mark.asyncio
async def test_missing_or_mismatched_record_has_one_not_found_surface(
    field: str,
    value: object,
) -> None:
    verified_actor = actor()
    entry_request = request()
    baseline = record_for(verified_actor, entry_request)
    lookup = LookupSpy(replace(baseline, **{field: value}))
    with pytest.raises(TaskAuthorizationNotFound) as caught:
        await authorize(
            verified_actor,
            policy(verified_actor),
            entry_request,
            GateSpies(FenceSpy(), lookup),
        )
    assert (caught.value.code, str(caught.value), repr(caught.value)) == (
        "task_not_found",
        "task not found",
        "TaskAuthorizationNotFound('task_not_found')",
    )
    assert len(lookup.queries) == 1


@pytest.mark.asyncio
async def test_missing_record_is_identical_to_owner_mismatch() -> None:
    verified_actor = actor()
    entry_request = request()
    baseline = record_for(verified_actor, entry_request)
    failures: list[tuple[type[BaseException], str, str]] = []
    for result in (None, replace(baseline, owner_digest=digest("wrong-owner"))):
        with pytest.raises(TaskAuthorizationNotFound) as caught:
            await authorize(
                verified_actor,
                policy(verified_actor),
                entry_request,
                GateSpies(FenceSpy(), LookupSpy(result)),
            )
        failures.append((type(caught.value), str(caught.value), repr(caught.value)))
    assert failures[0] == failures[1]


@pytest.mark.asyncio
async def test_policy_revision_advance_and_key_rotation_preserve_owner() -> None:
    original = actor()
    rotated_key = actor(key_id="key-two", key_fingerprint=digest("assertion-key-v2"))
    entry_request = request()
    first_lookup = LookupSpy(record_for(original, entry_request))
    second_policy = policy(
        rotated_key,
        revision="policy-two",
        observed_at=NOW,
    )
    second_request = replace(entry_request, expected_policy_revision="policy-two")
    second_lookup = LookupSpy(record_for(rotated_key, second_request))

    first = await authorize(
        original,
        policy(original),
        entry_request,
        GateSpies(FenceSpy(), first_lookup),
    )
    second = await authorize(
        rotated_key,
        second_policy,
        second_request,
        GateSpies(FenceSpy(), second_lookup),
    )

    assert original.actor_context_digest != rotated_key.actor_context_digest
    assert first.owner_digest == second.owner_digest
    assert first.task_revision == second.task_revision == TASK_REVISION
    assert len(first_lookup.queries) == len(second_lookup.queries) == 1


@pytest.mark.asyncio
async def test_session_and_delegation_changes_change_owner() -> None:
    original = actor()
    session_changed = actor(session_epoch="epoch-two")
    delegation_changed = actor(chain=(delegation(grant_ref="grant-two"),))
    entry_request = request()
    owners: list[str] = []
    for verified_actor in (original, session_changed, delegation_changed):
        decision = await authorize(
            verified_actor,
            policy(verified_actor),
            entry_request,
            GateSpies(FenceSpy(), LookupSpy(record_for(verified_actor, entry_request))),
        )
        owners.append(decision.owner_digest)
    assert len(set(owners)) == EXPECTED_OWNER_VARIANTS


@pytest.mark.asyncio
async def test_create_reads_second_fence_without_reusing_or_looking_up() -> None:
    verified_actor = actor()
    create_request = request(task_id=None)
    fence = FenceSpy(second_epoch=SECOND_EPOCH)
    lookup = LookupSpy(record_for(verified_actor, create_request))
    first = await authorize(
        verified_actor,
        policy(verified_actor),
        create_request,
        GateSpies(fence, lookup),
    )
    assert lookup.queries == []
    assert first.task_revision is None
    assert len(fence.current_calls) == 1

    next_now = NOW + timedelta(seconds=1)
    upstream_calls = 0
    confirmed = await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
        first,
        policy(verified_actor, observed_at=next_now),
        task_revision=CONFIRMED_TASK_REVISION,
        now=next_now,
    )
    assert len(fence.second_calls) == 1
    assert fence.second_calls[0][1] is first.previous_fence
    assert confirmed.previous_fence.snapshot.fence_epoch == SECOND_EPOCH
    assert confirmed.task_revision == CONFIRMED_TASK_REVISION
    assert lookup.queries == []
    assert upstream_calls == 0
    upstream_calls += 1
    assert upstream_calls == 1


@pytest.mark.parametrize(
    ("second_error", "expected"),
    [
        (FenceRejected(), AuthenticationRequired),
        (FenceUnavailable(), TaskAuthorizationUnavailable),
        (RuntimeError(SECRET), TaskAuthorizationUnavailable),
    ],
)
@pytest.mark.asyncio
async def test_second_fence_failure_blocks_before_upstream(
    second_error: BaseException,
    expected: type[Exception],
) -> None:
    verified_actor = actor()
    create_request = request(task_id=None)
    fence = FenceSpy(second_error=second_error)
    lookup = LookupSpy(None)
    first = await authorize(
        verified_actor,
        policy(verified_actor),
        create_request,
        GateSpies(fence, lookup),
    )
    upstream_calls = 0
    with pytest.raises(expected) as caught:
        await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
            first,
            policy(verified_actor),
            task_revision=CONFIRMED_TASK_REVISION,
            now=NOW + timedelta(seconds=1),
        )
    assert SECRET not in str(caught.value)
    assert SECRET not in repr(caught.value)
    assert lookup.queries == []
    assert upstream_calls == 0


@pytest.mark.asyncio
async def test_stale_second_fence_snapshot_is_unavailable() -> None:
    verified_actor = actor()
    create_request = request(task_id=None)
    fence = FenceSpy(second_epoch=0)
    lookup = LookupSpy(None)
    first = await authorize(
        verified_actor,
        policy(verified_actor, observed_at=NOW),
        create_request,
        GateSpies(fence, lookup),
    )
    with pytest.raises(TaskAuthorizationUnavailable):
        await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
            first,
            policy(verified_actor, observed_at=NOW + timedelta(seconds=1)),
            task_revision=CONFIRMED_TASK_REVISION,
            now=NOW + timedelta(seconds=1),
        )
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_second_fence_cannot_roll_back_the_fence_epoch() -> None:
    verified_actor = actor()
    create_request = request(task_id=None)
    fence = FenceSpy(first_epoch=SECOND_EPOCH, second_epoch=1)
    lookup = LookupSpy(None)
    first = await authorize(
        verified_actor,
        policy(verified_actor, observed_at=NOW),
        create_request,
        GateSpies(fence, lookup),
    )
    with pytest.raises(TaskAuthorizationUnavailable):
        await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
            first,
            policy(verified_actor, observed_at=NOW + timedelta(seconds=1)),
            task_revision=CONFIRMED_TASK_REVISION,
            now=NOW + timedelta(seconds=1),
        )
    assert len(fence.second_calls) == 1
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_second_primary_rejection_is_not_masked_by_stale_policy() -> None:
    verified_actor = actor()
    fence = FenceSpy(second_error=FenceRejected())
    lookup = LookupSpy(None)
    first = await authorize(
        verified_actor,
        policy(verified_actor, observed_at=NOW),
        request(task_id=None),
        GateSpies(fence, lookup),
    )
    with pytest.raises(AuthenticationRequired):
        await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
            first,
            policy(verified_actor, observed_at=NOW - timedelta(seconds=61)),
            now=NOW,
        )
    assert len(fence.second_calls) == 1
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_wrong_confirmation_type_is_unavailable_without_fence_read() -> None:
    fence = FenceSpy()
    lookup = LookupSpy(None)
    with pytest.raises(TaskAuthorizationUnavailable):
        await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
            cast(TaskAuthorizationDecision, object()),
            policy(actor()),
            now=NOW,
        )
    assert fence.current_calls == []
    assert fence.second_calls == []
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_confirmation_cannot_expand_the_actor_scope() -> None:
    verified_actor = actor()
    fence = FenceSpy()
    lookup = LookupSpy(None)
    first = await authorize(
        verified_actor,
        policy(verified_actor),
        request(task_id=None),
        GateSpies(fence, lookup),
    )
    escalated = replace(
        first,
        request=replace(
            first.request,
            effective_scopes=(READ_SCOPE, WRITE_SCOPE),
        ),
    )
    with pytest.raises(PolicyUnavailable):
        await TaskEntryAuthorizer(lookup, fence).confirm_before_send(
            escalated,
            policy(verified_actor),
            now=NOW,
        )
    assert fence.second_calls == []
    assert lookup.queries == []


@pytest.mark.asyncio
async def test_external_exception_with_secret_leaves_no_exception_chain() -> None:
    verified_actor = actor()
    entry_request = request()
    lookup = LookupSpy(None, error=RuntimeError(SECRET))
    with pytest.raises(TaskAuthorizationUnavailable) as caught:
        await authorize(
            verified_actor,
            policy(verified_actor),
            entry_request,
            GateSpies(FenceSpy(), lookup),
        )
    assert SECRET not in str(caught.value)
    assert SECRET not in repr(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert len(lookup.queries) == 1


def test_public_records_are_immutable_and_do_not_retain_child_identity() -> None:
    queries = [
        field.name
        for cls in (
            TaskEntryRequest,
            TaskAuthorizationQuery,
            TaskAuthorizationRecord,
            TaskAuthorizationDecision,
        )
        for field in fields(cls)
    ]
    forbidden = (
        "assertion",
        "jti",
        "token",
        "secret",
        "end_user",
        "agent",
        "session",
        "delegation_chain",
    )
    assert all(not any(part in name for part in forbidden) for name in queries)
    assert TaskAuthorizationRecord.__dataclass_params__.frozen


def test_policy_lifetime_must_extend_past_observation() -> None:
    verified_policy = policy(actor())
    with pytest.raises(ValueError, match="later than observed_at"):
        replace(verified_policy, not_after=verified_policy.observed_at)


def test_error_surfaces_are_fixed_and_map_to_expected_statuses() -> None:
    errors = (
        (AuthenticationRequired(), 401, "authentication_required", "authentication required"),
        (
            TaskAuthorizationUnavailable(),
            503,
            "task_authorization_unavailable",
            "task authorization unavailable",
        ),
        (
            PolicyUnavailable(),
            503,
            "task_authorization_unavailable",
            "task authorization unavailable",
        ),
        (TaskAuthorizationNotFound(), 404, "task_not_found", "task not found"),
    )
    for error, status_code, code, message in errors:
        assert error.status_code == status_code
        assert error.code == code
        assert str(error) == message
        assert repr(error) == f"{type(error).__name__}('{code}')"
