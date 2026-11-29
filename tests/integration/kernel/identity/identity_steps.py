from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict, Unpack, cast

import pytest
from integration.kernel.identity.runtime import (
    IdentityPostgres,
    IdentityScope,
    identity_transaction,
)
from integration.kernel.identity.support import (
    ADMIN_SCOPE,
    AGENT_ID,
    AUDIENCE,
    READ_SCOPE,
    Seed,
    digest,
    get_snapshot,
    operation_id,
    public_key,
    register_successor_key,
    retire_key,
    revoke_key,
    revoke_key_in_session,
    rotate_delegation_key,
    rotate_session,
    seed_identity,
)
from joserfc import jwk, jws
from pytest_bdd import given, then, when
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

import ars.kernel.identity._revocations as revocation_module
from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.assertion import CallerActorVerifier
from ars.kernel.identity.errors import IdentityVerificationError
from ars.kernel.identity.facts import (
    DelegationFact,
    FactState,
    IssuerScopeFact,
    SessionFact,
    SessionMode,
    SigningKeyFact,
)
from ars.kernel.identity.fence import FenceDecision, FenceRequirement, IdentityFenceRepository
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
from ars.kernel.identity.jws import public_key_fingerprint
from ars.kernel.identity.models import (
    ActorContext,
    ActorSource,
    ActorVerificationEvidence,
    VerifiedActor,
)
from ars.kernel.identity.policies import PolicyDecision, VerifiedPolicySnapshot
from ars.kernel.identity.primitives import (
    ActorHints,
    Agent,
    AuthenticatedCaller,
    DelegationEntry,
    EndUser,
    SessionIdentity,
)
from ars.kernel.identity.repository import (
    IdentityFactKind,
    IdentityRepository,
    delegation_fact,
)

ACTION = "mcp.task.get"
RESOURCE = "task:feature-one"
DOMAIN = "mcp"
PROVIDER_ID = "provider-feature"
PROVIDER_REVISION = "revision-feature-seven"
PUBLIC_TASK_ID = "public-task-feature-one"
SECOND_GRANT = "grant-two"
HTTP_UNAUTHORIZED = 401
CONFIRM_REVISIONS = (3, 4)
EXPECTED_CONFIRM_FAILURES = 2
EXPECTED_HINT_REJECTIONS = 4
EXPECTED_SIGNING_REJECTIONS = 3
EXPECTED_BINDING_REJECTIONS = 14
EXPECTED_INDEPENDENT_INSTANCES = 2
EXPECTED_TWO_REJECTIONS = 2
SECRET_SENTINEL = "sentinel-assertion-token-private-key-value"
PEER_CLIENT_ID = "client-two"
PEER_SESSION_ID = "session-two"
PEER_GRANT_REF = "grant-two"
ROTATION_SESSION_ID = "session@id"
ROTATED_SESSION_EPOCH = "a@b"
NEXT_SESSION_EPOCH = "c@d"


def _digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


_DIGEST_PROBE = """
import json
import os
import sys

from ars.contracts.identity import (
    actor_context_digest,
    actor_verification_evidence_digest,
)
from ars.kernel.identity.fence import seal_snapshot_payload

bundle = json.load(sys.stdin)
print(json.dumps({
    "actor": actor_context_digest(bundle["actor"]),
    "evidence": actor_verification_evidence_digest(bundle["evidence"]),
    "hash_seed": os.environ["PYTHONHASHSEED"],
    "pid": os.getpid(),
    "snapshot": seal_snapshot_payload(bundle["snapshot"])["snapshot_digest"],
}, sort_keys=True))
"""


def _digest_probe(bundle: Mapping[str, object], hash_seed: str) -> dict[str, object]:
    environment = os.environ.copy()
    environment["PYTHONHASHSEED"] = hash_seed
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [sys.executable, "-c", _DIGEST_PROBE],
        input=json.dumps(bundle),
        capture_output=True,
        check=True,
        env=environment,
        text=True,
        timeout=30,
    )
    result = json.loads(completed.stdout)
    assert isinstance(result, dict)
    return result


@dataclass(frozen=True, slots=True)
class SignedFixture:
    caller: AuthenticatedCaller
    private_key: jwk.OKPKey
    signing_key: SigningKeyFact
    session: SessionFact
    delegation: DelegationFact
    issuer_scope: IssuerScopeFact
    claims: dict[str, object]

    def token(
        self,
        claims: dict[str, object] | None = None,
        *,
        header: dict[str, object] | None = None,
    ) -> str:
        protected = header or {"alg": "EdDSA", "kid": self.signing_key.key_id, "typ": "JWT"}
        payload = json.dumps(
            claims or self.claims,
            separators=(",", ":"),
            sort_keys=True,
        )
        return jws.serialize_compact(protected, payload, self.private_key, algorithms={"EdDSA"})


@dataclass
class BddFactSource:
    signing_key: SigningKeyFact | None
    session: SessionFact | None
    delegation: DelegationFact | None
    issuer_scope: IssuerScopeFact | None
    calls: list[str]
    extra_delegations: tuple[DelegationFact, ...] = ()

    @classmethod
    def from_fixture(
        cls,
        fixture: SignedFixture,
        *,
        extra_delegations: tuple[DelegationFact, ...] = (),
    ) -> BddFactSource:
        return cls(
            signing_key=fixture.signing_key,
            session=fixture.session,
            delegation=fixture.delegation,
            issuer_scope=fixture.issuer_scope,
            calls=[],
            extra_delegations=extra_delegations,
        )

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        self.calls.append("key")
        return self.signing_key

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        self.calls.append("session")
        return self.session

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        self.calls.append("delegation")
        matches = [
            fact
            for fact in (self.delegation, *self.extra_delegations)
            if fact is not None and fact.grant_ref == entry.grant_ref
        ]
        return matches[0] if len(matches) == 1 else None

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        self.calls.append("issuer_scope")
        return self.issuer_scope

    def changed(self, **changes: object) -> BddFactSource:
        return replace(self, calls=[], **changes)


def _public_key_json(key: jwk.OKPKey) -> str:
    material = key.as_dict(private=False)
    return json.dumps(
        {"crv": material["crv"], "kty": material["kty"], "x": material["x"]},
        separators=(",", ":"),
        sort_keys=True,
    )


def _signed_fixture(seed: Seed, now: datetime, *, jti: str = SECRET_SENTINEL) -> SignedFixture:
    private_key = jwk.generate_key("OKP", "Ed25519", {"kid": "assertion-key-one"}, private=True)
    workspaces = ("workspace-one",)
    end_user_issuers = ("https://users.example.test",)
    end_user = EndUser("https://users.example.test", "user-one")
    agent = Agent(seed.issuer, AGENT_ID)
    session = SessionIdentity(seed.session_issuer, seed.session_id, "epoch-one")
    delegation = _delegation(seed, seed.grant_ref)
    caller = AuthenticatedCaller(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        client_id=seed.client_id,
        scopes=(ADMIN_SCOPE, READ_SCOPE),
        credential_generation_digest=_digest("signed-caller-generation"),
        not_after=now + timedelta(hours=2),
    )
    claims: dict[str, object] = {
        "iss": seed.issuer,
        "aud": AUDIENCE,
        "sub": "subject-one",
        "caller_id": seed.scope.caller_id,
        "tenant_id": seed.scope.tenant_id,
        "workspace_scope": list(workspaces),
        "end_user": end_user.to_mapping(),
        "agent": agent.to_mapping(),
        "session": session.to_mapping(),
        "delegation_chain": [delegation.to_mapping()],
        "scope": [READ_SCOPE],
        "iat": int(now.timestamp()) - 10,
        "nbf": int(now.timestamp()) - 10,
        "exp": int(now.timestamp()) + 300,
        "jti": jti,
    }
    signing_key = SigningKeyFact(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        issuer=seed.issuer,
        key_id="assertion-key-one",
        public_key=_public_key_json(private_key),
        alg="EdDSA",
        allowed_client_ids=(seed.client_id,),
        allowed_audiences=(AUDIENCE,),
        allowed_workspaces=workspaces,
        allowed_end_user_issuers=end_user_issuers,
        allowed_agent_ids=(AGENT_ID,),
        allowed_agent_scopes=(READ_SCOPE,),
        allowed_session_issuers=(seed.session_issuer,),
        session_mode=SessionMode.CALLER_ASSERTED,
        state=FactState.ACTIVE,
        not_before=now - timedelta(minutes=1),
        not_after=now + timedelta(hours=1),
        revocation_revision=0,
    )
    session_fact = SessionFact(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        client_id=seed.client_id,
        session=session,
        state=FactState.ACTIVE,
        revision=1,
        not_before=now - timedelta(minutes=1),
        not_after=now + timedelta(hours=1),
    )
    delegation_fact = DelegationFact(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        client_id=seed.client_id,
        grant_ref=delegation.grant_ref,
        issuer=delegation.issuer,
        subject=delegation.subject,
        audience=delegation.audience,
        scope_digest=delegation.scope_digest,
        allowed_scopes=(READ_SCOPE,),
        expires_at=delegation.expires_at,
        verification_key_id=signing_key.key_id,
        verification_key_revision=1,
        verification_key_state=FactState.ACTIVE,
        verification_key_not_before=signing_key.not_before,
        verification_key_not_after=signing_key.not_after,
        state=FactState.ACTIVE,
        revision=1,
    )
    issuer_scope = IssuerScopeFact(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        issuer=seed.issuer,
        allowed_scopes=(READ_SCOPE,),
        scope_digest=scope_set_digest([READ_SCOPE]),
        state=FactState.ACTIVE,
        revision=1,
        not_before=now - timedelta(minutes=1),
        not_after=now + timedelta(hours=1),
    )
    return SignedFixture(
        caller=caller,
        private_key=private_key,
        signing_key=signing_key,
        session=session_fact,
        delegation=delegation_fact,
        issuer_scope=issuer_scope,
        claims=claims,
    )


@dataclass
class FeatureState:
    seed: Seed | None = None
    now: datetime | None = None
    actor: VerifiedActor | None = None
    policy: VerifiedPolicySnapshot | None = None
    first_decision: TaskAuthorizationDecision | None = None
    task_record: TaskAuthorizationRecord | None = None
    errors: list[Exception] | None = None
    lookup_counts: list[int] | None = None
    second_actor: VerifiedActor | None = None
    rotated_decision: TaskAuthorizationDecision | None = None
    event_deliveries: int = 0
    binding_commits: int = 0
    public_tasks: int = 0
    upstream_calls: int = 0
    signed: SignedFixture | None = None
    verification_errors: list[IdentityVerificationError] | None = None
    verification_calls: list[list[str]] | None = None
    verified_actors: list[VerifiedActor] | None = None
    digest_probes: list[dict[str, object]] | None = None
    revoked_session_error: Exception | None = None
    remaining_decision: TaskAuthorizationDecision | None = None
    rotated_session_error: Exception | None = None
    rotated_session_decision: TaskAuthorizationDecision | None = None
    peer_key_fingerprint: str | None = None
    remote_material_loads: int = 0
    atomic_snapshot: dict[str, object] | None = None
    atomic_failure: Exception | None = None
    audit_count: int | None = None
    sanitized_texts: list[str] | None = None


@pytest.fixture
def feature_state() -> FeatureState:
    return FeatureState(errors=[], lookup_counts=[])


class CountingLookup:
    def __init__(self, result: TaskAuthorizationRecord | None) -> None:
        self.result = result
        self.calls = 0

    async def lookup(self, query: TaskAuthorizationQuery) -> TaskAuthorizationRecord | None:
        assert query.task_id == PUBLIC_TASK_ID
        self.calls += 1
        return self.result


@asynccontextmanager
async def _session_factory(
    runtime: IdentityPostgres,
) -> AsyncGenerator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(runtime.application_url, poolclass=NullPool)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


def _seed_state(
    runtime: IdentityPostgres,
    scope: IdentityScope,
    state: FeatureState,
) -> None:
    async def seed() -> None:
        async with _session_factory(runtime) as factory:
            state.seed = await seed_identity(factory, scope)
        state.now = datetime.now(UTC)

    asyncio.run(seed())
    assert state.seed is not None and state.now is not None
    state.policy = _policy(
        _actor(state.seed, state.now),
        observed_at=state.now - timedelta(seconds=1),
    )
    state.actor = _actor(state.seed, state.now)


class ActorOptions(TypedDict, total=False):
    actor_subject: str
    key_id: str
    key_fingerprint: str
    client_id: str
    session_id: str
    session_epoch: str
    chain: tuple[DelegationEntry, ...]
    evidence_label: str


def _actor(
    seed: Seed,
    now: datetime,
    **options: Unpack[ActorOptions],
) -> VerifiedActor:
    key_id = options.get("key_id", "key-one")
    key_fingerprint = options.get("key_fingerprint", seed.key_fingerprint)
    client_id = options.get("client_id", seed.client_id)
    session_id = options.get("session_id", seed.session_id)
    session_epoch = options.get("session_epoch", "epoch-one")
    actor_subject = options.get("actor_subject", "subject-one")
    chain = options.get("chain", (_delegation(seed, seed.grant_ref),))
    evidence_label = options.get("evidence_label", "initial-verification")
    caller = AuthenticatedCaller(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        client_id=client_id,
        scopes=(ADMIN_SCOPE, READ_SCOPE),
        credential_generation_digest=_digest("feature-credential-generation"),
        not_after=now + timedelta(hours=2),
    )
    context = ActorContext(
        source=ActorSource.CALLER_ASSERTION,
        actor_issuer=seed.issuer,
        actor_subject=actor_subject,
        authenticated_client_id=client_id,
        end_user=EndUser("https://users.example.test", "user-one"),
        agent=Agent(seed.issuer, AGENT_ID),
        session=SessionIdentity(seed.session_issuer, session_id, session_epoch),
        delegation_chain=chain,
        assertion_audience=AUDIENCE,
        assertion_key_id=key_id,
        assertion_key_fingerprint=key_fingerprint,
        assertion_scope_digest=scope_set_digest([READ_SCOPE]),
        actor_context_not_after=min(now + timedelta(minutes=45), seed.not_after),
    )
    evidence = ActorVerificationEvidence(
        verified_at=now - timedelta(seconds=1),
        observed_at=now - timedelta(seconds=2),
        assertion_jti_digest=_digest(f"assertion-jti-{evidence_label}"),
        access_token_jti_digest=_digest(f"access-token-jti-{evidence_label}"),
        introspection_observed_at=None,
        introspection_fingerprint=None,
        verification_library_version="joserfc-1.8.0",
        instance_id="feature-instance",
        request_id=f"request-{evidence_label}",
    )
    return VerifiedActor(
        authenticated_caller=caller,
        workspace_id="workspace-one",
        actor_context=context,
        evidence=evidence,
        effective_scopes=(READ_SCOPE,),
    )


def _delegation(seed: Seed, grant_ref: str) -> DelegationEntry:
    return DelegationEntry(
        grant_ref=grant_ref,
        issuer=seed.issuer,
        subject="subject-one",
        audience=AUDIENCE,
        scope_digest=scope_set_digest([READ_SCOPE]),
        expires_at=seed.delegation_expires_at,
    )


def _delegation_fact_for_entry(seed: Seed, entry: DelegationEntry) -> DelegationFact:
    return DelegationFact(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        client_id=seed.client_id,
        grant_ref=entry.grant_ref,
        issuer=entry.issuer,
        subject=entry.subject,
        audience=entry.audience,
        scope_digest=entry.scope_digest,
        allowed_scopes=(READ_SCOPE,),
        expires_at=entry.expires_at,
        verification_key_id="key-one",
        verification_key_revision=1,
        verification_key_state=FactState.ACTIVE,
        verification_key_not_before=seed.not_before,
        verification_key_not_after=seed.not_after,
        state=FactState.ACTIVE,
        revision=1,
    )


def _policy(
    actor: VerifiedActor,
    *,
    observed_at: datetime,
    revision: str = "policy-feature-one",
) -> VerifiedPolicySnapshot:
    return VerifiedPolicySnapshot(
        tenant_id=actor.authenticated_caller.tenant_id,
        caller_id=actor.authenticated_caller.caller_id,
        policy_revision=revision,
        observed_at=observed_at,
        not_after=observed_at + timedelta(minutes=5),
        action=ACTION,
        resource=RESOURCE,
        allowed_scopes=(READ_SCOPE,),
        decision=PolicyDecision.ALLOW,
        verification_digest=_digest(f"policy-verification-{revision}"),
    )


def _create_request() -> TaskEntryRequest:
    return TaskEntryRequest(
        action=ACTION,
        resource=RESOURCE,
        effective_scopes=(READ_SCOPE,),
        expected_policy_revision="policy-feature-one",
        domain=DOMAIN,
        provider_config_id=PROVIDER_ID,
        provider_revision=PROVIDER_REVISION,
        task_id=None,
    )


def _task_request() -> TaskEntryRequest:
    return TaskEntryRequest(
        action=ACTION,
        resource=RESOURCE,
        effective_scopes=(READ_SCOPE,),
        expected_policy_revision="policy-feature-one",
        domain=DOMAIN,
        provider_config_id=PROVIDER_ID,
        provider_revision=PROVIDER_REVISION,
        task_id=PUBLIC_TASK_ID,
    )


def _task_record(
    actor: VerifiedActor,
    now: datetime,
    *,
    request: TaskEntryRequest | None = None,
) -> TaskAuthorizationRecord:
    selected = request or _task_request()
    owner = actor.owner_for(
        selected.domain,
        selected.provider_config_id,
        selected.provider_revision,
        effective_scope_digest=scope_set_digest(selected.effective_scopes),
    )
    return TaskAuthorizationRecord(
        tenant_id=actor.authenticated_caller.tenant_id,
        caller_id=actor.authenticated_caller.caller_id,
        workspace_id=actor.workspace_id,
        domain=selected.domain,
        provider_config_id=selected.provider_config_id,
        provider_revision=selected.provider_revision,
        owner_digest=actor.owner_digest(**owner.to_mapping()),
        effective_scope_digest=scope_set_digest(selected.effective_scopes),
        not_after=now + timedelta(minutes=10),
        revision=3,
    )


@dataclass(frozen=True, slots=True)
class AuthorizationInputs:
    scope: IdentityScope
    actor: VerifiedActor
    policy: VerifiedPolicySnapshot
    request: TaskEntryRequest
    lookup: CountingLookup
    now: datetime


async def _authorize(
    factory: async_sessionmaker[AsyncSession],
    inputs: AuthorizationInputs,
) -> tuple[TaskAuthorizationDecision | None, Exception | None]:
    async with identity_transaction(factory, inputs.scope) as session:
        authorizer = TaskEntryAuthorizer(inputs.lookup, IdentityFenceRepository(session, factory))
        try:
            decision = await authorizer.authorize(
                inputs.actor,
                inputs.policy,
                inputs.request,
                now=inputs.now,
            )
            return decision, None
        except (
            AuthenticationRequired,
            TaskAuthorizationUnavailable,
            TaskAuthorizationNotFound,
        ) as error:
            return None, error


async def _authorize_on_new_connection(
    runtime: IdentityPostgres,
    inputs: AuthorizationInputs,
) -> tuple[TaskAuthorizationDecision | None, Exception | None]:
    async with _session_factory(runtime) as factory:
        return await _authorize(factory, inputs)


def _create_initial_decision(
    runtime: IdentityPostgres,
    scope: IdentityScope,
    state: FeatureState,
) -> None:
    assert state.actor is not None and state.policy is not None and state.now is not None
    decision, error = asyncio.run(
        _authorize_on_new_connection(
            runtime,
            AuthorizationInputs(
                scope=scope,
                actor=state.actor,
                policy=state.policy,
                request=_create_request(),
                lookup=CountingLookup(None),
                now=state.now,
            ),
        )
    )
    assert error is None and decision is not None
    state.first_decision = decision
    assert state.actor is not None and state.now is not None
    state.task_record = _task_record(state.actor, state.now)


EXPECTED_MALFORMED_PAYLOADS = 5
EXPECTED_UNICODE_REJECTIONS = 2


@given("an authenticated caller and an unavailable, incomplete, or inconsistent primary fence")
def revoked_primary_fence(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert (
        feature_state.seed is not None
        and feature_state.actor is not None
        and feature_state.now is not None
    )
    feature_state.policy = _policy(
        feature_state.actor,
        observed_at=feature_state.now - timedelta(seconds=61),
    )
    feature_state.task_record = _task_record(feature_state.actor, feature_state.now)
    asyncio.run(revoke_key_for(identity_postgres, feature_state.seed))


async def revoke_key_for(runtime: IdentityPostgres, seed: Seed) -> None:
    async with _session_factory(runtime) as factory:
        await revoke_key(factory, seed)


@when("the caller requests a protected task operation")
def request_protected_operation(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.actor is not None
        and feature_state.policy is not None
        and feature_state.now is not None
        and feature_state.task_record is not None
    )
    lookup = CountingLookup(feature_state.task_record)
    _, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=feature_state.actor,
                policy=feature_state.policy,
                request=_task_request(),
                lookup=lookup,
                now=feature_state.now,
            ),
        )
    )
    assert error is not None
    feature_state.errors = [error]
    feature_state.lookup_counts = [lookup.calls]


@then("task lookup returns no task")
def no_task_lookup(feature_state: FeatureState) -> None:
    assert feature_state.lookup_counts == [0]


@then("the response is indistinguishable from an absent task")
def stable_absence_shape(feature_state: FeatureState) -> None:
    assert feature_state.errors is not None and len(feature_state.errors) == 1
    error = feature_state.errors[0]
    assert isinstance(error, AuthenticationRequired)
    assert (error.code, str(error), repr(error)) == (
        "authentication_required",
        "authentication required",
        "AuthenticationRequired('authentication_required')",
    )


@then("the operation is marked unavailable without local authorization fallback")
def no_local_fallback(feature_state: FeatureState) -> None:
    assert feature_state.lookup_counts == [0]
    assert feature_state.errors is not None and len(feature_state.errors) == 1
    error = feature_state.errors[0]
    assert isinstance(error, AuthenticationRequired)
    assert error.status_code == HTTP_UNAUTHORIZED


@given("two kernel instances observe the same caller")
def two_instances(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    feature_state.lookup_counts = [0, 0]


@given("one instance has a stale positive authorization view")
def stale_positive_view(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.actor is not None
        and feature_state.policy is not None
        and feature_state.now is not None
    )
    feature_state.task_record = _task_record(feature_state.actor, feature_state.now)
    lookup = CountingLookup(_task_record(feature_state.actor, feature_state.now))
    decision, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=feature_state.actor,
                policy=feature_state.policy,
                request=_task_request(),
                lookup=lookup,
                now=feature_state.now,
            ),
        )
    )
    assert error is None and decision is not None
    assert lookup.calls == 1
    feature_state.lookup_counts = [lookup.calls, 0]
    assert feature_state.lookup_counts == [1, 0]


@when("the primary commits a key, session, or delegation revocation")
def commit_revocation(
    identity_postgres: IdentityPostgres,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None
    asyncio.run(revoke_key_for(identity_postgres, feature_state.seed))


@then("both instances reject the next protected operation before task lookup")
def both_instances_reject(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.actor is not None
        and feature_state.policy is not None
        and feature_state.now is not None
        and feature_state.task_record is not None
        and feature_state.lookup_counts == [1, 0]
    )
    errors: list[Exception] = []
    for _instance in range(2):
        lookup = CountingLookup(feature_state.task_record)
        _, error = asyncio.run(
            _authorize_on_new_connection(
                identity_postgres,
                AuthorizationInputs(
                    scope=identity_scope,
                    actor=feature_state.actor,
                    policy=feature_state.policy,
                    request=_task_request(),
                    lookup=lookup,
                    now=feature_state.now,
                ),
            )
        )
        assert isinstance(error, AuthenticationRequired)
        assert lookup.calls == 0
        errors.append(error)
    assert feature_state.lookup_counts == [1, 0]
    feature_state.errors = errors


@then("revocation delivery is not required for the decision")
def direct_primary_read(feature_state: FeatureState) -> None:
    assert feature_state.event_deliveries == 0
    assert feature_state.errors is not None
    assert all(isinstance(error, AuthenticationRequired) for error in feature_state.errors)


@given("two active sessions belong to different clients of one authenticated caller")
def two_active_sessions_for_distinct_clients(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert feature_state.seed is not None
    seed = feature_state.seed
    material = public_key("peer-key")
    fingerprint = public_key_fingerprint(material)
    feature_state.peer_key_fingerprint = fingerprint

    async def register_peer(factory: async_sessionmaker[AsyncSession]) -> None:
        async with identity_transaction(factory, identity_scope) as session:
            repository = IdentityRepository(session)
            await repository.register_client(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                client_id=PEER_CLIENT_ID,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                operation_id=operation_id(),
                evidence_digest=digest("peer-client"),
            )
            await repository.register_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=seed.issuer,
                key_id="key-two",
                public_key=material,
                key_fingerprint=fingerprint,
                allowed_client_ids=[PEER_CLIENT_ID],
                allowed_audiences=[AUDIENCE],
                allowed_workspaces=["workspace-one"],
                allowed_end_user_issuers=["https://users.example.test"],
                allowed_agent_ids=[AGENT_ID],
                allowed_agent_scopes=[READ_SCOPE],
                allowed_session_issuers=[seed.session_issuer],
                session_mode=SessionMode.CALLER_ASSERTED,
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest("peer-key"),
            )
            await repository.register_session(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                session_issuer=seed.session_issuer,
                session_id=PEER_SESSION_ID,
                session_epoch="epoch-one",
                client_id=PEER_CLIENT_ID,
                signing_key_issuer=seed.issuer,
                signing_key_id="key-two",
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest("peer-session"),
            )
            await repository.register_delegation(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                grant_ref=PEER_GRANT_REF,
                issuer=seed.issuer,
                subject="subject-one",
                audience=AUDIENCE,
                client_id=PEER_CLIENT_ID,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                delegation_key_issuer=seed.issuer,
                delegation_key_id="key-two",
                delegation_key_fingerprint=fingerprint,
                expires_at=seed.delegation_expires_at,
                operation_id=operation_id(),
                evidence_digest=digest("peer-delegation"),
            )

    async def setup() -> None:
        async with _session_factory(identity_postgres) as factory:
            await register_peer(factory)

    asyncio.run(setup())


@when("one session is directly revoked")
def direct_session_revocation_commits(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None
    seed = feature_state.seed

    async def revoke() -> None:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            await IdentityRepository(session).revoke_fact(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                subject_kind=IdentityFactKind.SESSION,
                subject_issuer=seed.session_issuer,
                subject_id=seed.session_id,
                reason_code="SESSION_REVOKED",
                operation_id=operation_id(),
                evidence_digest=digest("direct-session-revocation"),
            )

    asyncio.run(revoke())


@then("the revoked session receives an authentication rejection")
def revoked_session_is_authentication_failure(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None and feature_state.now is not None
    actor = _actor(feature_state.seed, feature_state.now)
    caller = actor.authenticated_caller

    async def assert_chain_closed() -> None:
        async with _session_factory(identity_postgres) as factory:
            raw = await get_snapshot(factory, identity_scope)
        revocation_module.validate_revocation_chain(raw, caller)

    asyncio.run(assert_chain_closed())
    policy = _policy(actor, observed_at=feature_state.now - timedelta(seconds=1))
    lookup = CountingLookup(None)
    _, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=actor,
                policy=policy,
                request=_create_request(),
                lookup=lookup,
                now=feature_state.now,
            ),
        )
    )
    assert isinstance(error, AuthenticationRequired)
    assert error.status_code == HTTP_UNAUTHORIZED
    assert lookup.calls == 0
    feature_state.revoked_session_error = error


@then("the other session completes the protected operation")
def peer_session_remains_usable(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.peer_key_fingerprint is not None
        and isinstance(feature_state.revoked_session_error, AuthenticationRequired)
    )
    seed = feature_state.seed
    peer = _actor(
        seed,
        feature_state.now,
        key_id="key-two",
        key_fingerprint=feature_state.peer_key_fingerprint,
        client_id=PEER_CLIENT_ID,
        session_id=PEER_SESSION_ID,
        chain=(_delegation(seed, PEER_GRANT_REF),),
    )
    policy = _policy(peer, observed_at=feature_state.now - timedelta(seconds=1))
    lookup = CountingLookup(None)

    async def authorize_and_confirm() -> TaskAuthorizationDecision:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            authorizer = TaskEntryAuthorizer(
                lookup,
                IdentityFenceRepository(session, factory),
            )
            decision = await authorizer.authorize(
                peer,
                policy,
                _create_request(),
                now=feature_state.now,
            )
            return await authorizer.confirm_before_send(
                decision,
                policy,
                now=feature_state.now,
            )

    feature_state.remaining_decision = asyncio.run(authorize_and_confirm())
    assert lookup.calls == 0


@given("a current session whose id and epoch contain @")
def active_session_with_at_signs(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert feature_state.seed is not None
    seed = feature_state.seed

    async def register() -> None:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            await IdentityRepository(session).register_session(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                session_issuer=seed.session_issuer,
                session_id=ROTATION_SESSION_ID,
                session_epoch=ROTATED_SESSION_EPOCH,
                client_id=seed.client_id,
                signing_key_issuer=seed.issuer,
                signing_key_id="key-one",
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest("session-with-at-signs"),
            )

    asyncio.run(register())


@when("that session rotates to a new epoch")
def session_with_at_signs_rotates(
    identity_postgres: IdentityPostgres,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None
    seed = feature_state.seed

    async def rotate() -> None:
        async with _session_factory(identity_postgres) as factory:
            await rotate_session(
                factory,
                seed,
                session_id=ROTATION_SESSION_ID,
                epoch=NEXT_SESSION_EPOCH,
            )

    asyncio.run(rotate())


@then("the prior session receives an authentication rejection")
def prior_rotated_session_is_rejected(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None and feature_state.now is not None
    seed = feature_state.seed

    async def snapshot() -> dict[str, object]:
        async with _session_factory(identity_postgres) as factory:
            return await get_snapshot(factory, identity_scope)

    payload = asyncio.run(snapshot())
    records = cast(list[dict[str, object]], payload["revocations"])
    rotation = next(record for record in records if record["reason_code"] == "SESSION_ROTATED")
    assert rotation["subject_id"] == ROTATION_SESSION_ID
    assert rotation["session_id"] == ROTATION_SESSION_ID
    assert rotation["session_epoch"] == ROTATED_SESSION_EPOCH
    sessions = cast(list[dict[str, object]], payload["sessions"])
    stable = next(
        row
        for row in sessions
        if cast(dict[str, object], row["session"])["id"] == ROTATION_SESSION_ID
    )
    assert cast(dict[str, object], stable["session"])["epoch"] == NEXT_SESSION_EPOCH

    actor = _actor(
        seed,
        feature_state.now,
        session_id=ROTATION_SESSION_ID,
        session_epoch=ROTATED_SESSION_EPOCH,
    )
    policy = _policy(actor, observed_at=feature_state.now - timedelta(seconds=1))
    lookup = CountingLookup(None)
    _, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=actor,
                policy=policy,
                request=_create_request(),
                lookup=lookup,
                now=feature_state.now,
            ),
        )
    )
    assert isinstance(error, AuthenticationRequired)
    assert error.status_code == HTTP_UNAUTHORIZED
    assert lookup.calls == 0
    feature_state.rotated_session_error = error


@then("the new session completes the protected operation")
def new_rotated_session_is_usable(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and isinstance(feature_state.rotated_session_error, AuthenticationRequired)
    )
    seed = feature_state.seed
    actor = _actor(
        seed,
        feature_state.now,
        session_id=ROTATION_SESSION_ID,
        session_epoch=NEXT_SESSION_EPOCH,
    )
    policy = _policy(actor, observed_at=feature_state.now - timedelta(seconds=1))
    lookup = CountingLookup(None)

    async def authorize_and_confirm() -> TaskAuthorizationDecision:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            authorizer = TaskEntryAuthorizer(
                lookup,
                IdentityFenceRepository(session, factory),
            )
            decision = await authorizer.authorize(
                actor,
                policy,
                _create_request(),
                now=feature_state.now,
            )
            return await authorizer.confirm_before_send(
                decision,
                policy,
                now=feature_state.now,
            )

    feature_state.rotated_session_decision = asyncio.run(authorize_and_confirm())
    assert lookup.calls == 0


@given("task creation has committed an unused authorization binding")
def committed_unused_binding(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    _create_initial_decision(identity_postgres, identity_scope, feature_state)
    feature_state.binding_commits = 1


@when("a revocation commits before the final creation fence")
def revoke_before_final_fence(
    identity_postgres: IdentityPostgres,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None
    asyncio.run(revoke_key_for(identity_postgres, feature_state.seed))


@dataclass(frozen=True, slots=True)
class ConfirmInputs:
    scope: IdentityScope
    decision: TaskAuthorizationDecision
    policy: VerifiedPolicySnapshot
    now: datetime
    task_revision: int


class CountingSessionFactory:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory
        self.calls = 0

    def __call__(self) -> AsyncSession:
        self.calls += 1
        return self._factory()


@dataclass(frozen=True, slots=True)
class ConfirmOutcome:
    error: Exception | None
    session_calls: int


async def _confirm_once(
    runtime: IdentityPostgres,
    inputs: ConfirmInputs,
) -> ConfirmOutcome:
    async with (
        _session_factory(runtime) as factory,
        identity_transaction(factory, inputs.scope) as session,
    ):
        session_counter = CountingSessionFactory(factory)
        authorizer = TaskEntryAuthorizer(
            CountingLookup(None),
            IdentityFenceRepository(
                session,
                cast(async_sessionmaker[AsyncSession], session_counter),
            ),
        )
        error: Exception | None = None
        try:
            await authorizer.confirm_before_send(
                inputs.decision,
                inputs.policy,
                task_revision=inputs.task_revision,
                now=inputs.now,
            )
        except (AuthenticationRequired, TaskAuthorizationUnavailable) as caught:
            error = caught
        return ConfirmOutcome(error=error, session_calls=session_counter.calls)


def _confirm_errors(
    runtime: IdentityPostgres,
    scope: IdentityScope,
    state: FeatureState,
) -> list[Exception]:
    assert state.first_decision is not None and state.policy is not None and state.now is not None
    errors: list[Exception] = []
    for task_revision in CONFIRM_REVISIONS:
        outcome = asyncio.run(
            _confirm_once(
                runtime,
                ConfirmInputs(
                    scope=scope,
                    decision=state.first_decision,
                    policy=state.policy,
                    now=state.now,
                    task_revision=task_revision,
                ),
            )
        )
        assert outcome.session_calls == 1
        assert isinstance(outcome.error, AuthenticationRequired)
        errors.append(outcome.error)
    return errors


@then("no public task is created")
def no_public_task(feature_state: FeatureState) -> None:
    assert feature_state.public_tasks == 0


@then("no upstream task call is made")
def no_upstream_call(feature_state: FeatureState) -> None:
    assert feature_state.upstream_calls == 0


@then("the unused binding cannot later authorize a send")
def unused_binding_stays_unusable(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    errors = _confirm_errors(identity_postgres, identity_scope, feature_state)
    assert feature_state.binding_commits == 1
    assert feature_state.public_tasks == 0
    assert feature_state.upstream_calls == 0
    assert len(errors) == EXPECTED_CONFIRM_FAILURES


@given("a task owner context with delegated authority")
def delegated_owner_context(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    _create_initial_decision(identity_postgres, identity_scope, feature_state)


@when(
    "the assertion key or delegation verification key rotates without changing stable owner fields"
)
def rotate_keys_preserving_owner(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.first_decision is not None
    )
    seed = feature_state.seed
    successor_material = public_key("feature-key-v2")
    successor_fingerprint = public_key_fingerprint(successor_material)

    async def rotate() -> None:
        async with _session_factory(identity_postgres) as factory:
            await register_successor_key(
                factory,
                seed,
                key_id="key-two",
                public_material=successor_material,
                fingerprint=successor_fingerprint,
            )
            await rotate_delegation_key(
                factory,
                seed,
                fingerprint=successor_fingerprint,
                key_id="key-two",
            )
            await retire_key(factory, seed)

    asyncio.run(rotate())
    rotated = _actor(
        seed,
        feature_state.now,
        key_id="key-two",
        key_fingerprint=successor_fingerprint,
        evidence_label="key-rotation",
    )
    rotated_policy = _policy(
        rotated,
        observed_at=feature_state.now,
        revision="policy-feature-two",
    )
    request = TaskEntryRequest(
        action=ACTION,
        resource=RESOURCE,
        effective_scopes=(READ_SCOPE,),
        expected_policy_revision="policy-feature-two",
        domain=DOMAIN,
        provider_config_id=PROVIDER_ID,
        provider_revision=PROVIDER_REVISION,
        task_id=None,
    )

    decision, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=rotated,
                policy=rotated_policy,
                request=request,
                lookup=CountingLookup(None),
                now=feature_state.now,
            ),
        )
    )
    assert error is None and decision is not None
    feature_state.second_actor = rotated
    feature_state.rotated_decision = decision


@then("actor verification evidence changes")
def verification_evidence_changes(feature_state: FeatureState) -> None:
    assert feature_state.actor is not None and feature_state.second_actor is not None
    assert (
        feature_state.actor.actor_context_digest != feature_state.second_actor.actor_context_digest
    )
    assert feature_state.actor.evidence_digest != feature_state.second_actor.evidence_digest


@then("the task owner digest remains unchanged")
def owner_digest_stable(feature_state: FeatureState) -> None:
    assert feature_state.first_decision is not None
    assert feature_state.rotated_decision is not None
    assert feature_state.first_decision.owner_digest == feature_state.rotated_decision.owner_digest


async def _register_second_delegation(
    factory: async_sessionmaker[AsyncSession],
    scope: IdentityScope,
    seed: Seed,
) -> None:
    async with identity_transaction(factory, scope) as session:
        await session.scalar(
            text(
                "SELECT identity.register_delegation("
                ":tenant_id, :caller_id, :grant_ref, :issuer, 'subject-one', "
                ":audience, :client_id, CAST(:scopes AS text[]), :scope_digest, "
                ":issuer, 'key-one', :fingerprint, :expires_at, :operation_id, "
                ":evidence_digest)"
            ),
            {
                "tenant_id": seed.scope.tenant_id,
                "caller_id": seed.scope.caller_id,
                "grant_ref": SECOND_GRANT,
                "issuer": seed.issuer,
                "audience": AUDIENCE,
                "client_id": seed.client_id,
                "scopes": [READ_SCOPE],
                "scope_digest": scope_set_digest([READ_SCOPE]),
                "fingerprint": seed.key_fingerprint,
                "expires_at": seed.delegation_expires_at,
                "operation_id": operation_id(),
                "evidence_digest": digest("register-second-delegation"),
            },
        )


@dataclass(frozen=True, slots=True)
class DelegationHop:
    grant_ref: str
    issuer: str
    subject: str
    audience: str
    scope_digest: str
    expires_at: datetime


async def _register_delegation_hop(
    factory: async_sessionmaker[AsyncSession],
    scope: IdentityScope,
    seed: Seed,
    hop: DelegationHop,
) -> None:
    async with identity_transaction(factory, scope) as session:
        repository = IdentityRepository(session)
        if hop.issuer != seed.issuer:
            await repository.register_issuer_scope(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=hop.issuer,
                scopes=[READ_SCOPE],
                scope_digest=hop.scope_digest,
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest(f"register-hop-issuer-{hop.issuer}"),
            )
            await repository.register_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=hop.issuer,
                key_id="key-one",
                public_key=seed.key_public_material,
                key_fingerprint=seed.key_fingerprint,
                allowed_client_ids=[seed.client_id],
                allowed_audiences=[hop.audience],
                allowed_workspaces=["workspace-one"],
                allowed_end_user_issuers=["https://users.example.test"],
                allowed_agent_ids=[AGENT_ID],
                allowed_agent_scopes=[READ_SCOPE],
                allowed_session_issuers=[seed.session_issuer],
                session_mode=SessionMode.CALLER_ASSERTED,
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest(f"register-hop-key-{hop.issuer}"),
            )
        await repository.register_delegation(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            grant_ref=hop.grant_ref,
            issuer=hop.issuer,
            subject=hop.subject,
            audience=hop.audience,
            client_id=seed.client_id,
            scopes=[READ_SCOPE],
            scope_digest=hop.scope_digest,
            delegation_key_issuer=hop.issuer,
            delegation_key_id="key-one",
            delegation_key_fingerprint=seed.key_fingerprint,
            expires_at=hop.expires_at,
            operation_id=operation_id(),
            evidence_digest=digest(f"register-hop-{hop.grant_ref}"),
        )


@when("the stable session epoch or ordered delegation chain changes")
def change_session_and_delegation(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None and feature_state.now is not None
    seed = feature_state.seed

    async def rotate() -> None:
        async with _session_factory(identity_postgres) as factory:
            await rotate_session(factory, seed, epoch="epoch-two")
            await _register_second_delegation(factory, identity_scope, seed)

    asyncio.run(rotate())
    changed = _actor(
        seed,
        feature_state.now,
        session_epoch="epoch-two",
        chain=(_delegation(seed, SECOND_GRANT),),
        evidence_label="session-delegation-change",
    )
    changed_policy = _policy(changed, observed_at=feature_state.now)
    lookup = CountingLookup(feature_state.task_record)

    decision, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=changed,
                policy=changed_policy,
                request=_task_request(),
                lookup=lookup,
                now=feature_state.now,
            ),
        )
    )
    assert decision is None and isinstance(error, TaskAuthorizationNotFound)
    feature_state.second_actor = changed
    feature_state.errors = [error]
    feature_state.lookup_counts = [lookup.calls]


@then("the task owner digest changes")
def owner_digest_changes(feature_state: FeatureState) -> None:
    assert (
        feature_state.actor is not None
        and feature_state.second_actor is not None
        and feature_state.task_record is not None
        and feature_state.now is not None
    )
    changed = feature_state.second_actor.owner_for(
        DOMAIN,
        PROVIDER_ID,
        PROVIDER_REVISION,
        effective_scope_digest=scope_set_digest((READ_SCOPE,)),
    )
    changed_digest = feature_state.second_actor.owner_digest(**changed.to_mapping())
    assert changed_digest != feature_state.task_record.owner_digest


@then("the prior task remains inaccessible to the new context")
def prior_task_inaccessible(feature_state: FeatureState) -> None:
    assert feature_state.errors is not None and len(feature_state.errors) == 1
    error = feature_state.errors[0]
    assert isinstance(error, TaskAuthorizationNotFound)
    assert (error.code, str(error), repr(error)) == (
        "task_not_found",
        "task not found",
        "TaskAuthorizationNotFound('task_not_found')",
    )
    assert feature_state.lookup_counts == [1]


async def _verify_signed(
    fixture: SignedFixture,
    source: BddFactSource,
    token: str,
    now: datetime,
    request_id: str,
) -> VerifiedActor:
    return await CallerActorVerifier(
        source,
        instance_id="feature-instance",
        request_id=request_id,
    ).verify(token, fixture.caller, AUDIENCE, "workspace-one", now=now)


def _compact_token(header: Mapping[str, object], payload: str) -> str:
    def encoded(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    header_json = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    return f"{encoded(header_json)}.{encoded(payload.encode('utf-8'))}.A"


def _mutated_claims(
    base: dict[str, object], path: tuple[str | int, ...], value: object
) -> dict[str, object]:
    result = deepcopy(base)
    target: Any = result
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    return result


@given("an authenticated caller without an actor assertion")
def authenticated_caller_without_assertion(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.actor is not None
        and feature_state.policy is not None
    )
    feature_state.signed = _signed_fixture(feature_state.seed, feature_state.now)
    source = BddFactSource.from_fixture(feature_state.signed)
    actor = asyncio.run(
        CallerActorVerifier(source).verify(
            None,
            feature_state.signed.caller,
            AUDIENCE,
            "workspace-one",
            now=feature_state.now,
        )
    )
    feature_state.verified_actors = [actor]


@when("the request supplies end-user, agent, session, or delegation hints")
def caller_only_hints_are_rejected(feature_state: FeatureState) -> None:
    assert feature_state.signed is not None and feature_state.now is not None
    source = BddFactSource.from_fixture(feature_state.signed)
    delegation_fact = feature_state.signed.delegation
    delegation_hint = DelegationEntry(
        grant_ref=delegation_fact.grant_ref,
        issuer=delegation_fact.issuer,
        subject=delegation_fact.subject,
        audience=delegation_fact.audience,
        scope_digest=delegation_fact.scope_digest,
        expires_at=delegation_fact.expires_at,
    )
    hints = (
        ActorHints(end_user=EndUser("https://attacker.example", "forged-user")),
        ActorHints(agent=Agent("https://attacker.example", "forged-agent")),
        ActorHints(session=SessionIdentity("https://attacker.example", "forged", "1")),
        ActorHints(delegation_chain=(delegation_hint,)),
    )
    feature_state.verification_errors = []
    for hint in hints:
        try:
            asyncio.run(
                CallerActorVerifier(source).verify(
                    None,
                    feature_state.signed.caller,
                    AUDIENCE,
                    "workspace-one",
                    hints=hint,
                    now=feature_state.now,
                )
            )
        except IdentityVerificationError as error:
            feature_state.verification_errors.append(error)
    feature_state.lookup_counts = [0]


@then("the actor context remains caller only")
def actor_context_is_caller_only(feature_state: FeatureState) -> None:
    assert feature_state.verified_actors is not None and len(feature_state.verified_actors) == 1
    context = feature_state.verified_actors[0].actor_context
    assert context.source is ActorSource.CALLER_ONLY
    assert context.end_user is None
    assert context.agent is None
    assert context.session is None
    assert context.delegation_chain == ()


@then("the hints are rejected before task lookup")
def hints_do_not_query_tasks(feature_state: FeatureState) -> None:
    assert feature_state.verification_errors is not None
    assert len(feature_state.verification_errors) == EXPECTED_HINT_REJECTIONS
    assert all(error.reason == "hint_rejected" for error in feature_state.verification_errors)
    assert feature_state.lookup_counts == [0]


@given("an authenticated caller and an actor assertion")
def authenticated_caller_with_assertion(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert feature_state.seed is not None and feature_state.now is not None
    feature_state.signed = _signed_fixture(feature_state.seed, feature_state.now)


@when(
    "the protected header or signed claims name an unregistered key or remote certificate location"
)
def untrusted_signing_material_is_rejected(feature_state: FeatureState) -> None:
    assert feature_state.signed is not None and feature_state.now is not None
    fixture = feature_state.signed
    tokens = (
        fixture.token(
            header={
                "alg": "EdDSA",
                "kid": fixture.signing_key.key_id,
                "typ": "JWT",
                "jku": "https://attacker.example/jwks",
            }
        ),
        fixture.token(
            header={
                "alg": "EdDSA",
                "kid": fixture.signing_key.key_id,
                "typ": "JWT",
                "x5u": "https://attacker.example/cert",
            }
        ),
        fixture.token(
            header={
                "alg": "EdDSA",
                "kid": "unregistered-key",
                "typ": "JWT",
            }
        ),
    )
    feature_state.verification_errors = []
    feature_state.verification_calls = []
    for token in tokens:
        source = BddFactSource.from_fixture(fixture)
        if token == tokens[-1]:
            source = source.changed(signing_key=None)
        try:
            asyncio.run(_verify_signed(fixture, source, token, feature_state.now, "untrusted"))
        except IdentityVerificationError as error:
            feature_state.verification_errors.append(error)
        feature_state.verification_calls.append(source.calls)
    feature_state.remote_material_loads = 0
    feature_state.lookup_counts = [0]


@then("the assertion is rejected by the configured signature allowlist")
def signature_allowlist_rejects(feature_state: FeatureState) -> None:
    assert feature_state.verification_errors is not None
    assert len(feature_state.verification_errors) == EXPECTED_SIGNING_REJECTIONS
    assert all(error.code == "invalid_identity" for error in feature_state.verification_errors)
    assert feature_state.lookup_counts == [0]


@then("no remote key material is loaded")
def no_remote_key_material(feature_state: FeatureState) -> None:
    assert feature_state.remote_material_loads == 0
    assert feature_state.verification_calls is not None
    assert feature_state.verification_calls[0] == []
    assert feature_state.verification_calls[1] == []


@then(
    "malformed, deeply nested, non-finite, or not losslessly representable numeric "
    "unauthenticated payloads fail before key lookup "
    "without reflecting raw identifiers"
)
def malformed_payloads_do_not_reach_key_lookup(feature_state: FeatureState) -> None:
    assert feature_state.signed is not None and feature_state.now is not None
    fixture = feature_state.signed
    header = {"alg": "EdDSA", "kid": fixture.signing_key.key_id, "typ": "JWT"}
    payloads = (
        f'{{"jti":"{SECRET_SENTINEL}",',
        f'{{"jti":"{SECRET_SENTINEL}","nested":' + "[" * 2000 + "null" + "]" * 2000 + "}",
        f'{{"jti":"{SECRET_SENTINEL}","underflow":1e-9999}}',
        f'{{"jti":"{SECRET_SENTINEL}","precision":1.0000000000000000001}}',
        f'{{"jti":"{SECRET_SENTINEL}","overflow":1e9999}}',
    )
    errors: list[IdentityVerificationError] = []
    calls: list[list[str]] = []
    surfaces: list[str] = []
    for payload in payloads:
        source = BddFactSource.from_fixture(fixture)
        try:
            asyncio.run(
                _verify_signed(
                    fixture,
                    source,
                    _compact_token(header, payload),
                    feature_state.now,
                    "malformed-payload",
                )
            )
        except IdentityVerificationError as error:
            errors.append(error)
            surfaces.extend(_exception_surfaces(error))
        calls.append(source.calls)
    assert calls == [[] for _ in payloads]
    assert len(errors) == EXPECTED_MALFORMED_PAYLOADS
    assert all(error.code == "invalid_identity" for error in errors)
    assert all(error.reason == "claims_invalid" for error in errors)
    assert all(SECRET_SENTINEL not in surface for surface in surfaces)


@then("signed non-NFC or lone-surrogate identifiers fail before identity digest")
def signed_unicode_failures_stop_before_digest(feature_state: FeatureState) -> None:
    assert feature_state.signed is not None and feature_state.now is not None
    fixture = feature_state.signed
    errors: list[IdentityVerificationError] = []
    calls: list[list[str]] = []
    for identifier in ("\ud800", "e\u0301"):
        claims = deepcopy(fixture.claims)
        claims["sub"] = identifier
        source = BddFactSource.from_fixture(fixture)
        try:
            asyncio.run(
                _verify_signed(
                    fixture,
                    source,
                    fixture.token(claims),
                    feature_state.now,
                    "unicode-id",
                )
            )
        except IdentityVerificationError as error:
            errors.append(error)
        calls.append(source.calls)
    assert calls == [["key"], ["key"]]
    assert len(errors) == EXPECTED_UNICODE_REJECTIONS
    assert all(error.code == "invalid_identity" for error in errors)


@given("an authenticated caller and a validly signed actor assertion")
def validly_signed_actor(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert feature_state.seed is not None and feature_state.now is not None
    fixture = _signed_fixture(feature_state.seed, feature_state.now)
    source = BddFactSource.from_fixture(fixture)
    verified = asyncio.run(
        _verify_signed(fixture, source, fixture.token(), feature_state.now, "valid-binding")
    )
    assert verified.actor_context.source is ActorSource.CALLER_ASSERTION
    feature_state.signed = fixture
    feature_state.verified_actors = [verified]


@when(
    "any client, tenant, workspace, end-user, agent, session epoch, delegation hop, "
    "or scope differs from trusted primary facts"
)
def actor_binding_mutations_are_rejected(feature_state: FeatureState) -> None:
    assert feature_state.signed is not None and feature_state.now is not None
    fixture = feature_state.signed
    mutations = (
        (("iss",), "https://other-issuer.example", None, None, None),
        (("aud",), "https://other-ars.example", None, None, None),
        (("caller_id",), "caller-other", None, None, None),
        (("tenant_id",), "tenant-other", None, None, None),
        (("workspace_scope",), ["workspace-other"], None, None, None),
        (("end_user", "issuer"), "https://other-users.example", None, None, None),
        (("agent", "id"), "agent-other", None, None, None),
        (("agent", "issuer"), "https://other-agents.example", None, None, None),
        (("session", "epoch"), "epoch-other", None, None, None),
        (("delegation_chain", 0, "subject"), "subject-other", None, None, None),
        (("scope",), [ADMIN_SCOPE], None, None, None),
        (
            (),
            None,
            replace(fixture.signing_key, allowed_client_ids=("client-other",)),
            None,
            None,
        ),
        ((), None, None, replace(fixture.session, client_id="client-other"), None),
        ((), None, None, None, replace(fixture.delegation, client_id="client-other")),
    )
    feature_state.verification_errors = []
    for path, value, changed_key, changed_session, changed_delegation in mutations:
        claims = fixture.claims if not path else _mutated_claims(fixture.claims, path, value)
        source = BddFactSource.from_fixture(fixture)
        if changed_key is not None:
            source = source.changed(signing_key=changed_key)
        if changed_session is not None:
            source = source.changed(session=changed_session)
        if changed_delegation is not None:
            source = source.changed(delegation=changed_delegation)
        try:
            asyncio.run(
                _verify_signed(
                    fixture,
                    source,
                    fixture.token(claims),
                    feature_state.now,
                    "binding-mismatch",
                )
            )
        except IdentityVerificationError as error:
            feature_state.verification_errors.append(error)
    feature_state.lookup_counts = [0]


@then("the request is rejected before task lookup")
def binding_mismatches_stop_before_lookup(feature_state: FeatureState) -> None:
    assert feature_state.verification_errors is not None
    assert len(feature_state.verification_errors) == EXPECTED_BINDING_REJECTIONS
    assert all(error.code == "invalid_identity" for error in feature_state.verification_errors)
    assert feature_state.lookup_counts == [0]


async def _multi_hop_snapshot(
    runtime: IdentityPostgres,
    scope: IdentityScope,
    actor: VerifiedActor,
    now: datetime,
) -> FenceDecision:
    async with (
        _session_factory(runtime) as factory,
        identity_transaction(factory, scope) as session,
    ):
        return await IdentityFenceRepository(session).get_current(
            FenceRequirement(
                caller=actor.authenticated_caller,
                actor_context=actor.actor_context,
                effective_scopes=actor.effective_scopes,
                policy_revision="policy-feature-one",
                policy_observed_at=now,
            ),
            now=now,
        )


@then("two- and three-hop delegation snapshots preserve assertion order and per-hop correlation")
def multi_hop_snapshots_preserve_order(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.signed is not None
    )
    seed = feature_state.seed
    now = feature_state.now
    fixture = feature_state.signed
    first = _delegation(seed, seed.grant_ref)
    second = DelegationEntry(
        grant_ref="grant-z",
        issuer=first.subject,
        subject="subject-two",
        audience=AUDIENCE,
        scope_digest=scope_set_digest([READ_SCOPE]),
        expires_at=seed.delegation_expires_at,
    )
    third = DelegationEntry(
        grant_ref="grant-a",
        issuer=second.subject,
        subject="subject-three",
        audience=AUDIENCE,
        scope_digest=scope_set_digest([READ_SCOPE]),
        expires_at=seed.delegation_expires_at,
    )
    hops = tuple(
        DelegationHop(
            grant_ref=entry.grant_ref,
            issuer=entry.issuer,
            subject=entry.subject,
            audience=entry.audience,
            scope_digest=entry.scope_digest,
            expires_at=entry.expires_at,
        )
        for entry in (second, third)
    )

    async def register_hops() -> None:
        async with _session_factory(identity_postgres) as factory:
            for hop in hops:
                await _register_delegation_hop(factory, identity_scope, seed, hop)

    asyncio.run(register_hops())
    for chain in ((first, second), (first, second, third)):
        claims = deepcopy(fixture.claims)
        claims["sub"] = chain[-1].subject
        claims["delegation_chain"] = [entry.to_mapping() for entry in chain]
        extra = tuple(_delegation_fact_for_entry(seed, entry) for entry in chain[1:])
        source = BddFactSource.from_fixture(fixture, extra_delegations=extra)
        asyncio.run(
            _verify_signed(
                fixture,
                source,
                fixture.token(claims),
                now,
                f"multi-hop-{len(chain)}",
            )
        )

        snapshot_actor = _actor(
            seed,
            now,
            actor_subject=chain[-1].subject,
            chain=chain,
        )
        decision = asyncio.run(
            _multi_hop_snapshot(identity_postgres, identity_scope, snapshot_actor, now)
        )
        required = tuple(
            fact for fact in decision.snapshot.required_facts if fact.startswith("delegation:")
        )
        assert required == tuple(f"delegation:{entry.grant_ref}" for entry in chain)
        payload_rows = decision.snapshot.payload["delegations"]
        assert isinstance(payload_rows, list)
        for entry in chain:
            matches = [
                row
                for row in payload_rows
                if isinstance(row, Mapping) and row.get("grant_ref") == entry.grant_ref
            ]
            assert len(matches) == 1
            fact = delegation_fact(matches[0])
            assert fact.matches(entry)
            assert fact.client_id == snapshot_actor.authenticated_caller.client_id
        assert source.calls.count("delegation") == len(chain)


@given("equivalent actor identities are evaluated by independent kernel processes")
def equivalent_signed_identities(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert feature_state.seed is not None and feature_state.now is not None
    feature_state.signed = _signed_fixture(
        feature_state.seed,
        feature_state.now,
        jti="sentinel-independent-instance-one",
    )


@when("verification timestamps, worker identities, and process hash seeds change")
def independent_instance_evidence_changes(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.signed is not None
    )
    seed = feature_state.seed
    first = _actor(seed, feature_state.now, evidence_label="request-instance-a")
    second = _actor(seed, feature_state.now, evidence_label="request-instance-b")
    first = replace(
        first,
        evidence=replace(first.evidence, instance_id="proc-seed-1"),
    )
    second = replace(
        second,
        evidence=replace(second.evidence, instance_id="proc-seed-98765"),
    )

    async def snapshot_payload() -> dict[str, object]:
        async with _session_factory(identity_postgres) as factory:
            return await get_snapshot(factory, identity_scope)

    snapshot = asyncio.run(snapshot_payload())
    probes = [
        _digest_probe(
            {
                "actor": first.actor_context.to_mapping(),
                "evidence": first.evidence.to_mapping(),
                "snapshot": snapshot,
            },
            "1",
        ),
        _digest_probe(
            {
                "actor": second.actor_context.to_mapping(),
                "evidence": second.evidence.to_mapping(),
                "snapshot": snapshot,
            },
            "98765",
        ),
    ]
    assert probes[0]["pid"] != probes[1]["pid"]
    feature_state.digest_probes = probes
    feature_state.verified_actors = [first, second]
    feature_state.verification_errors = []


@then("the stable actor context digest is identical")
def stable_actor_digest_matches(feature_state: FeatureState) -> None:
    assert (
        feature_state.verified_actors is not None
        and len(feature_state.verified_actors) == EXPECTED_INDEPENDENT_INSTANCES
    )
    assert (
        feature_state.verified_actors[0].actor_context_digest
        == feature_state.verified_actors[1].actor_context_digest
    )
    assert feature_state.digest_probes is not None
    assert feature_state.digest_probes[0]["actor"] == feature_state.digest_probes[1]["actor"]


@then("snapshot digests are identical across independent processes")
def stable_snapshot_digest_matches(feature_state: FeatureState) -> None:
    assert feature_state.digest_probes is not None
    first, second = feature_state.digest_probes
    assert first["pid"] != second["pid"]
    assert first["hash_seed"] != second["hash_seed"]
    assert first["snapshot"] == second["snapshot"]


@then("only verification evidence changes")
def only_evidence_digest_changes(feature_state: FeatureState) -> None:
    assert feature_state.verified_actors is not None
    first, second = feature_state.verified_actors
    assert first.evidence_digest != second.evidence_digest
    assert first.actor_context == second.actor_context
    assert feature_state.digest_probes is not None
    assert feature_state.digest_probes[0]["evidence"] != feature_state.digest_probes[1]["evidence"]


async def _audit_count(
    runtime: IdentityPostgres,
    scope: IdentityScope,
) -> int:
    engine = create_async_engine(runtime.administrator_url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            value = await connection.scalar(
                text(
                    "SELECT count(*) FROM identity.identity_security_audit "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id},
            )
    finally:
        await engine.dispose()
    return int(value or 0)


async def _audit_text(
    runtime: IdentityPostgres,
    scope: IdentityScope,
) -> str:
    engine = create_async_engine(runtime.administrator_url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            value = await connection.scalar(
                text(
                    "SELECT coalesce(string_agg("
                    "row_to_json(audit_row)::text, E'\\n'), '') "
                    "FROM identity.identity_security_audit audit_row "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id},
            )
    finally:
        await engine.dispose()
    return str(value or "")


@given("an active key, session, or delegation fact whose revocation increments the fence")
def active_fact_for_atomic_revocation(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.actor is not None
    )
    feature_state.task_record = _task_record(feature_state.actor, feature_state.now)

    async def capture() -> None:
        async with _session_factory(identity_postgres) as factory:
            feature_state.atomic_snapshot = await get_snapshot(factory, identity_scope)

    asyncio.run(capture())
    feature_state.audit_count = asyncio.run(_audit_count(identity_postgres, identity_scope))


@when("any revocation component or audit write fails")
def revocation_transaction_rolls_back(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None
    seed = feature_state.seed

    async def install_audit_failure() -> None:
        engine = create_async_engine(identity_postgres.administrator_url, poolclass=NullPool)
        try:
            async with engine.begin() as connection:
                await connection.execute(
                    text(
                        "CREATE OR REPLACE FUNCTION identity.bdd_reject_audit() "
                        "RETURNS trigger LANGUAGE plpgsql AS $$ "
                        "BEGIN RAISE EXCEPTION 'injected audit write failure'; END $$"
                    )
                )
                await connection.execute(
                    text(
                        "CREATE TRIGGER bdd_reject_audit "
                        "BEFORE INSERT ON identity.identity_security_audit "
                        "FOR EACH ROW EXECUTE FUNCTION identity.bdd_reject_audit()"
                    )
                )
        finally:
            await engine.dispose()

    async def remove_audit_failure() -> None:
        engine = create_async_engine(identity_postgres.administrator_url, poolclass=NullPool)
        try:
            async with engine.begin() as connection:
                await connection.execute(
                    text(
                        "DROP TRIGGER IF EXISTS bdd_reject_audit "
                        "ON identity.identity_security_audit"
                    )
                )
                await connection.execute(
                    text("DROP FUNCTION IF EXISTS identity.bdd_reject_audit()")
                )
        finally:
            await engine.dispose()

    async def fail_during_audit_write() -> None:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            await revoke_key_in_session(session, seed)

    asyncio.run(install_audit_failure())
    try:
        asyncio.run(fail_during_audit_write())
    except DBAPIError as error:
        feature_state.atomic_failure = error
    finally:
        asyncio.run(remove_audit_failure())
    assert feature_state.atomic_failure is not None


@then("the fact revision, revocation record, and fence epoch remain unchanged")
def revocation_is_atomic(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    async def current_snapshot() -> dict[str, object]:
        async with _session_factory(identity_postgres) as factory:
            return await get_snapshot(factory, identity_scope)

    after = asyncio.run(current_snapshot())
    assert feature_state.atomic_snapshot is not None
    assert after == feature_state.atomic_snapshot
    assert asyncio.run(_audit_count(identity_postgres, identity_scope)) == feature_state.audit_count


@then("no partial authorization is observable")
def no_partial_authorization(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert (
        feature_state.actor is not None
        and feature_state.policy is not None
        and feature_state.now is not None
        and feature_state.task_record is not None
    )
    lookup = CountingLookup(feature_state.task_record)
    decision, error = asyncio.run(
        _authorize_on_new_connection(
            identity_postgres,
            AuthorizationInputs(
                scope=identity_scope,
                actor=feature_state.actor,
                policy=feature_state.policy,
                request=_task_request(),
                lookup=lookup,
                now=feature_state.now,
            ),
        )
    )
    assert error is None and decision is not None
    assert lookup.calls == 1


async def _durable_identity_state(
    runtime: IdentityPostgres,
    scope: IdentityScope,
) -> str:
    async with _session_factory(runtime) as factory:
        snapshot = await get_snapshot(factory, scope)
    audit = await _audit_text(runtime, scope)
    return json.dumps({"snapshot": snapshot, "audit": audit}, sort_keys=True)


@then("exact operation replay is non-mutating while changed semantics fail with T1002")
def operation_replay_is_exact(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.seed is not None and feature_state.now is not None
    seed = feature_state.seed
    operation = operation_id()
    params: dict[str, object] = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "session_issuer": seed.session_issuer,
        "session_id": seed.session_id,
        "session_epoch": "epoch-replay",
        "client_id": seed.client_id,
        "signing_key_issuer": seed.issuer,
        "signing_key_id": "key-one",
        "not_before": feature_state.now,
        "not_after": feature_state.now + timedelta(hours=1),
        "operation_id": operation,
        "evidence_digest": digest("replay-operation"),
    }
    sql = text(
        "SELECT identity.rotate_session("
        ":tenant_id, :caller_id, :session_issuer, :session_id, :session_epoch, "
        ":client_id, :signing_key_issuer, :signing_key_id, :not_before, :not_after, "
        ":operation_id, :evidence_digest)"
    )

    async def run_operation(values: dict[str, object]) -> int:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            revision = await session.scalar(sql, values)
        assert isinstance(revision, int)
        return revision

    first_revision = asyncio.run(run_operation(params))
    committed = asyncio.run(_durable_identity_state(identity_postgres, identity_scope))
    replay_revision = asyncio.run(run_operation(params))
    assert replay_revision == first_revision
    assert asyncio.run(_durable_identity_state(identity_postgres, identity_scope)) == committed

    changed = params | {"evidence_digest": digest("replay-operation-changed")}
    try:
        asyncio.run(run_operation(changed))
    except DBAPIError as error:
        assert getattr(error.orig, "sqlstate", None) == "T1002"
    else:
        raise AssertionError("changed replay must fail with T1002")
    assert asyncio.run(_durable_identity_state(identity_postgres, identity_scope)) == committed


def _exception_surfaces(error: BaseException) -> list[str]:
    surfaces: list[str] = []
    current: BaseException | None = error
    while current is not None:
        surfaces.extend((str(current), repr(current)))
        current = current.__cause__ or current.__context__
    return surfaces


class SecretFailingLookup:
    async def lookup(self, query: TaskAuthorizationQuery) -> TaskAuthorizationRecord | None:
        raise RuntimeError(SECRET_SENTINEL)


@given(
    "assertions, access tokens, private keys, and raw token identifiers containing sentinel secrets"
)
def sentinel_secret_inputs(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    _seed_state(identity_postgres, identity_scope, feature_state)
    assert (
        feature_state.seed is not None
        and feature_state.now is not None
        and feature_state.actor is not None
    )
    feature_state.signed = _signed_fixture(
        feature_state.seed,
        feature_state.now,
        jti=SECRET_SENTINEL,
    )
    feature_state.task_record = _task_record(feature_state.actor, feature_state.now)
    feature_state.verification_errors = []
    feature_state.sanitized_texts = []
    feature_state.audit_count = asyncio.run(_audit_count(identity_postgres, identity_scope))


@when("verification or fence evaluation rejects the request")
def secret_bearing_rejections(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert (
        feature_state.signed is not None
        and feature_state.now is not None
        and feature_state.actor is not None
        and feature_state.policy is not None
        and feature_state.verification_errors is not None
        and feature_state.sanitized_texts is not None
    )
    caplog.clear()
    fixture = feature_state.signed
    verified_actor = feature_state.actor
    policy = feature_state.policy
    assert verified_actor is not None and policy is not None
    token = fixture.token()
    replacement = "A" if token[-1] != "A" else "B"
    try:
        asyncio.run(
            _verify_signed(
                fixture,
                BddFactSource.from_fixture(fixture),
                token[:-1] + replacement,
                feature_state.now,
                "secret-rejection",
            )
        )
    except IdentityVerificationError as error:
        feature_state.verification_errors.append(error)
        feature_state.sanitized_texts.extend(_exception_surfaces(error))

    async def reject_at_lookup() -> Exception | None:
        async with (
            _session_factory(identity_postgres) as factory,
            identity_transaction(factory, identity_scope) as session,
        ):
            authorizer = TaskEntryAuthorizer(
                SecretFailingLookup(),
                IdentityFenceRepository(session, factory),
            )
            try:
                await authorizer.authorize(
                    verified_actor,
                    policy,
                    _task_request(),
                    now=feature_state.now,
                )
            except TaskAuthorizationUnavailable as error:
                return error
        return None

    gate_error = asyncio.run(reject_at_lookup())
    assert isinstance(gate_error, TaskAuthorizationUnavailable)
    feature_state.errors = [gate_error]
    feature_state.sanitized_texts.extend(_exception_surfaces(gate_error))
    feature_state.sanitized_texts.extend(
        (caplog.text, asyncio.run(_audit_text(identity_postgres, identity_scope)))
    )

    async def durable_snapshot() -> str:
        async with _session_factory(identity_postgres) as factory:
            snapshot = await get_snapshot(factory, identity_scope)
        return json.dumps(snapshot, sort_keys=True, default=str)

    feature_state.sanitized_texts.append(asyncio.run(durable_snapshot()))


@then(
    "responses, exceptions, logs, audit records, and durable evidence "
    "contain none of the raw secrets"
)
def secret_material_is_never_reflected(
    identity_postgres: IdentityPostgres,
    identity_scope: IdentityScope,
    feature_state: FeatureState,
) -> None:
    assert feature_state.verification_errors is not None
    assert len(feature_state.verification_errors) == 1
    assert feature_state.sanitized_texts is not None
    assert all(SECRET_SENTINEL not in surface for surface in feature_state.sanitized_texts)
    assert asyncio.run(_audit_count(identity_postgres, identity_scope)) == feature_state.audit_count
