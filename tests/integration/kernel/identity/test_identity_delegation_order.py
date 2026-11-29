from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest
from integration.kernel.identity.runtime import IdentityScope, identity_transaction
from integration.kernel.identity.support import (
    ADMIN_SCOPE,
    AGENT_ID,
    AUDIENCE,
    READ_SCOPE,
    Seed,
    digest,
    operation_id,
    public_key,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.facts import SessionMode
from ars.kernel.identity.fence import (
    FenceRejected,
    FenceRequirement,
    FenceUnavailable,
    IdentityFenceRepository,
    seal_snapshot_payload,
    snapshot_from_payload,
)
from ars.kernel.identity.gate import TaskEntryAuthorizer
from ars.kernel.identity.gate_ports import (
    AuthenticationRequired,
    TaskAuthorizationQuery,
    TaskAuthorizationRecord,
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
    Agent,
    AuthenticatedCaller,
    DelegationEntry,
    EndUser,
    SessionIdentity,
)
from ars.kernel.identity.repository import IdentityFactKind, IdentityRepository

CHAIN_REFS = ("grant-z", "grant-m", "grant-a")
CHAIN_ISSUERS = (
    "https://delegation.example.test",
    "https://delegation-two.example.test",
    "https://delegation-three.example.test",
)
REVOKED_UNRELATED_REF = "grant-other-revoked"
SECOND_REVOKED_UNRELATED_REF = "grant-first-revoked"
ACTION = "mcp.task.get"
RESOURCE = "task:delegation-order"
DOMAIN = "mcp"
PROVIDER_ID = "provider-delegation-order"
PROVIDER_REVISION = "revision-one"
HTTP_UNAUTHORIZED = 401


async def _register_chain(
    session_factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    size: int,
) -> tuple[DelegationEntry, ...]:
    entries: list[DelegationEntry] = []
    async with identity_transaction(session_factory, seed.scope) as session:
        repository = IdentityRepository(session)
        for index in range(1, size):
            issuer = CHAIN_ISSUERS[index]
            key_id = f"chain-key-{index}"
            material = public_key(key_id)
            fingerprint = public_key_fingerprint(material)
            await repository.register_issuer_scope(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=issuer,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest(f"issuer-{index}"),
            )
            await repository.register_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=issuer,
                key_id=key_id,
                public_key=material,
                key_fingerprint=fingerprint,
                allowed_client_ids=[seed.client_id],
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
                evidence_digest=digest(f"key-{index}"),
            )
        for index in reversed(range(size)):
            issuer = CHAIN_ISSUERS[index]
            subject = CHAIN_ISSUERS[index + 1] if index + 1 < size else "subject-chain-final"
            key_id = "key-one" if index == 0 else f"chain-key-{index}"
            fingerprint = seed.key_fingerprint
            if index:
                material = public_key(key_id)
                fingerprint = public_key_fingerprint(material)
            await repository.register_delegation(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                grant_ref=CHAIN_REFS[index],
                issuer=issuer,
                subject=subject,
                audience=AUDIENCE,
                client_id=seed.client_id,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                delegation_key_issuer=issuer,
                delegation_key_id=key_id,
                delegation_key_fingerprint=fingerprint,
                expires_at=seed.delegation_expires_at,
                operation_id=operation_id(),
                evidence_digest=digest(f"grant-{index}"),
            )
            entries.append(
                DelegationEntry(
                    CHAIN_REFS[index],
                    issuer,
                    subject,
                    AUDIENCE,
                    scope_set_digest([READ_SCOPE]),
                    seed.delegation_expires_at,
                )
            )
    entries.sort(key=lambda entry: CHAIN_REFS.index(entry.grant_ref))
    return tuple(entries)


async def _register_and_revoke_delegation(
    session_factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    grant_ref: str,
) -> None:
    async with identity_transaction(session_factory, seed.scope) as session:
        repository = IdentityRepository(session)
        await repository.register_delegation(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            grant_ref=grant_ref,
            issuer=seed.issuer,
            subject="subject-chain-final",
            audience=AUDIENCE,
            client_id=seed.client_id,
            scopes=[READ_SCOPE],
            scope_digest=scope_set_digest([READ_SCOPE]),
            delegation_key_issuer=seed.issuer,
            delegation_key_id="key-one",
            delegation_key_fingerprint=seed.key_fingerprint,
            expires_at=seed.delegation_expires_at,
            operation_id=operation_id(),
            evidence_digest=digest(f"register-{grant_ref}"),
        )
        await repository.revoke_fact(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            subject_kind=IdentityFactKind.DELEGATION,
            subject_issuer=seed.issuer,
            subject_id=grant_ref,
            reason_code="DELEGATION_REVOKED",
            operation_id=operation_id(),
            evidence_digest=digest(f"revoke-{grant_ref}"),
        )


def _requirement(seed: Seed, chain: tuple[DelegationEntry, ...]) -> FenceRequirement:
    now = datetime.now(UTC)
    caller = AuthenticatedCaller(
        seed.scope.tenant_id,
        seed.scope.caller_id,
        seed.client_id,
        (ADMIN_SCOPE, READ_SCOPE),
        digest("chain-caller-generation"),
        now + timedelta(hours=2),
    )
    context = ActorContext(
        source=ActorSource.CALLER_ASSERTION,
        actor_issuer=seed.issuer,
        actor_subject="subject-chain-final",
        authenticated_client_id=seed.client_id,
        end_user=EndUser("https://users.example.test", "user-one"),
        agent=Agent("https://agents.example.test", AGENT_ID),
        session=SessionIdentity(seed.session_issuer, seed.session_id, "epoch-one"),
        delegation_chain=chain,
        assertion_audience=AUDIENCE,
        assertion_key_id="key-one",
        assertion_key_fingerprint=seed.key_fingerprint,
        assertion_scope_digest=scope_set_digest([READ_SCOPE]),
        actor_context_not_after=min(
            now + timedelta(minutes=30),
            seed.not_after,
            seed.delegation_expires_at,
        ),
    )
    return FenceRequirement(caller, context, (READ_SCOPE,), "policy-chain", now)


def _caller_only_requirement(seed: Seed) -> FenceRequirement:
    caller_only = _requirement(seed, ())
    return replace(
        caller_only,
        actor_context=ActorContext(
            source=ActorSource.CALLER_ONLY,
            actor_issuer=None,
            actor_subject=None,
            authenticated_client_id=seed.client_id,
            end_user=None,
            agent=None,
            session=None,
            delegation_chain=(),
            assertion_audience=None,
            assertion_key_id=None,
            assertion_key_fingerprint=None,
            assertion_scope_digest=None,
            actor_context_not_after=caller_only.caller.not_after,
        ),
    )


class _UnusedTaskLookup:
    async def lookup(self, query: TaskAuthorizationQuery) -> TaskAuthorizationRecord | None:
        raise AssertionError(f"task lookup must not run: {query}")


def _gate_inputs(
    seed: Seed,
    chain: tuple[DelegationEntry, ...],
    now: datetime,
) -> tuple[VerifiedActor, VerifiedPolicySnapshot, TaskEntryRequest]:
    requirement = _requirement(seed, chain)
    actor = VerifiedActor(
        authenticated_caller=requirement.caller,
        workspace_id="workspace-one",
        actor_context=requirement.actor_context,
        evidence=ActorVerificationEvidence(
            verified_at=now - timedelta(seconds=1),
            observed_at=now - timedelta(seconds=2),
            assertion_jti_digest=digest("delegation-order-jti"),
            access_token_jti_digest=digest("delegation-order-token"),
            introspection_observed_at=None,
            introspection_fingerprint=None,
            verification_library_version="joserfc-1.8.0",
            instance_id="delegation-order-instance",
            request_id="delegation-order-request",
        ),
        effective_scopes=(READ_SCOPE,),
    )
    policy = VerifiedPolicySnapshot(
        tenant_id=seed.scope.tenant_id,
        caller_id=seed.scope.caller_id,
        policy_revision="policy-chain",
        observed_at=now - timedelta(seconds=1),
        not_after=now + timedelta(minutes=5),
        action=ACTION,
        resource=RESOURCE,
        allowed_scopes=(READ_SCOPE,),
        decision=PolicyDecision.ALLOW,
        verification_digest=digest("delegation-order-policy"),
    )
    request = TaskEntryRequest(
        action=ACTION,
        resource=RESOURCE,
        effective_scopes=(READ_SCOPE,),
        expected_policy_revision="policy-chain",
        domain=DOMAIN,
        provider_config_id=PROVIDER_ID,
        provider_revision=PROVIDER_REVISION,
        task_id=None,
    )
    return actor, policy, request


async def _payload_in_chain_order(
    session_factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    chain: tuple[DelegationEntry, ...],
) -> dict[str, object]:
    async with identity_transaction(session_factory, seed.scope) as session:
        value = await session.scalar(
            text(
                "SELECT identity.get_current_snapshot(:tenant_id, :caller_id, :client_id, "
                "CAST(:grant_refs AS text[]))"
            ),
            {
                "tenant_id": seed.scope.tenant_id,
                "caller_id": seed.scope.caller_id,
                "client_id": seed.client_id,
                "grant_refs": [entry.grant_ref for entry in chain],
            },
        )
    assert isinstance(value, dict)
    return value


async def _snapshot_with_one_revoked_unrelated_delegation(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> tuple[Seed, tuple[DelegationEntry, ...], dict[str, object]]:
    seed = await seed_identity(session_factory, identity_scope)
    current_chain = await _register_chain(session_factory, seed, 1)
    await _register_and_revoke_delegation(
        session_factory,
        seed,
        REVOKED_UNRELATED_REF,
    )
    payload = await _payload_in_chain_order(session_factory, seed, current_chain)
    return seed, current_chain, payload


@pytest.mark.parametrize("size", [2, 3])
@pytest.mark.asyncio
async def test_delegation_snapshot_preserves_assertion_chain_order(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
    size: int,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    chain = await _register_chain(session_factory, seed, size)
    requirement = _requirement(seed, chain)
    payload = await _payload_in_chain_order(session_factory, seed, chain)
    facts = cast(list[dict[str, object]], payload["delegations"])
    assert [fact["grant_ref"] for fact in facts] == list(CHAIN_REFS[:size])

    snapshot = snapshot_from_payload(seal_snapshot_payload(payload), requirement)
    snapshot_facts = cast(list[dict[str, object]], snapshot.payload["delegations"])
    assert [fact["grant_ref"] for fact in snapshot_facts] == list(CHAIN_REFS[:size])
    async with identity_transaction(session_factory, seed.scope) as session:
        decision = await IdentityFenceRepository(session).get_current(requirement)
    decision_facts = cast(list[dict[str, object]], decision.snapshot.payload["delegations"])
    assert [fact["grant_ref"] for fact in decision_facts] == list(CHAIN_REFS[:size])


@pytest.mark.parametrize("size", [2, 3])
@pytest.mark.asyncio
async def test_delegation_snapshot_rejects_reversed_order_and_hop_mismatch(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
    size: int,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    chain = await _register_chain(session_factory, seed, size)
    requirement = _requirement(seed, chain)
    payload = await _payload_in_chain_order(session_factory, seed, chain)
    reversed_payload = deepcopy(payload)
    cast(list[dict[str, object]], reversed_payload["delegations"]).reverse()
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(seal_snapshot_payload(reversed_payload), requirement)

    mismatched = (
        replace(chain[0], subject="wrong-first-hop"),
        *chain[1:],
    )
    async with identity_transaction(session_factory, seed.scope) as session:
        with pytest.raises(FenceRejected):
            await IdentityFenceRepository(session).get_current(_requirement(seed, mismatched))


@pytest.mark.asyncio
async def test_revoked_unrelated_delegation_does_not_break_other_fences(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    current_chain = await _register_chain(session_factory, seed, 1)
    await _register_and_revoke_delegation(
        session_factory,
        seed,
        REVOKED_UNRELATED_REF,
    )
    await _register_and_revoke_delegation(
        session_factory,
        seed,
        SECOND_REVOKED_UNRELATED_REF,
    )

    caller_only = _caller_only_requirement(seed)
    async with identity_transaction(session_factory, seed.scope) as session:
        caller_only_decision = await IdentityFenceRepository(session).get_current(caller_only)
    assert caller_only_decision.snapshot.payload["delegations"] == []
    revoked = cast(
        list[dict[str, object]],
        caller_only_decision.snapshot.payload["revoked_delegations"],
    )
    assert [fact["grant_ref"] for fact in revoked] == [
        SECOND_REVOKED_UNRELATED_REF,
        REVOKED_UNRELATED_REF,
    ]
    foreign = deepcopy(dict(caller_only_decision.snapshot.payload))
    cast(list[dict[str, object]], foreign["revoked_delegations"])[0]["caller_id"] = "foreign-caller"
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(seal_snapshot_payload(foreign), caller_only)
    duplicate = deepcopy(dict(caller_only_decision.snapshot.payload))
    duplicate_rows = cast(list[dict[str, object]], duplicate["revoked_delegations"])
    duplicate_rows.append(deepcopy(duplicate_rows[0]))
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(seal_snapshot_payload(duplicate), caller_only)

    valid = _requirement(seed, current_chain)
    async with identity_transaction(session_factory, seed.scope) as session:
        valid_decision = await IdentityFenceRepository(session).get_current(valid)
    assert [
        fact["grant_ref"]
        for fact in cast(list[dict[str, object]], valid_decision.snapshot.payload["delegations"])
    ] == [current_chain[0].grant_ref]

    revoked_chain = (replace(current_chain[0], grant_ref=REVOKED_UNRELATED_REF),)
    revoked_requirement = _requirement(seed, revoked_chain)
    actor, policy, request = _gate_inputs(
        seed,
        revoked_chain,
        revoked_requirement.policy_observed_at,
    )
    async with identity_transaction(session_factory, seed.scope) as session:
        with pytest.raises(AuthenticationRequired) as caught:
            await TaskEntryAuthorizer(
                _UnusedTaskLookup(),
                IdentityFenceRepository(session),
            ).authorize(
                actor,
                policy,
                request,
                now=revoked_requirement.policy_observed_at,
            )
    assert caught.value.status_code == HTTP_UNAUTHORIZED


@pytest.mark.asyncio
async def test_active_and_revoked_delegation_evidence_must_be_disjoint(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed, current_chain, payload = await _snapshot_with_one_revoked_unrelated_delegation(
        session_factory,
        identity_scope,
    )
    evidence = cast(list[dict[str, object]], deepcopy(payload["revoked_delegations"]))[0]
    active = deepcopy(evidence)
    active.update(
        {
            "state": "ACTIVE",
            "revocation_revision": 0,
            "revoked_at": None,
        }
    )
    payload["delegations"] = [active]
    revoked_chain = (replace(current_chain[0], grant_ref=REVOKED_UNRELATED_REF),)
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(
            seal_snapshot_payload(payload),
            _requirement(seed, revoked_chain),
        )


@pytest.mark.asyncio
async def test_revoked_delegation_evidence_without_revocation_is_unavailable(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed, _, payload = await _snapshot_with_one_revoked_unrelated_delegation(
        session_factory,
        identity_scope,
    )
    payload["delegations"] = []
    payload["revocations"] = []
    payload["fence"] = {
        "fence_epoch": 1,
        "last_revocation_id": None,
        "updated_at": cast(dict[str, object], payload["fence"])["updated_at"],
    }
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(
            seal_snapshot_payload(payload),
            _caller_only_requirement(seed),
        )


@pytest.mark.asyncio
async def test_delegation_revocation_without_evidence_is_unavailable(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed, _, payload = await _snapshot_with_one_revoked_unrelated_delegation(
        session_factory,
        identity_scope,
    )
    payload["delegations"] = []
    payload["revoked_delegations"] = []
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(
            seal_snapshot_payload(payload),
            _caller_only_requirement(seed),
        )


@pytest.mark.asyncio
async def test_delegation_revocation_evidence_fields_must_match_exactly(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed, current_chain, payload = await _snapshot_with_one_revoked_unrelated_delegation(
        session_factory,
        identity_scope,
    )
    assert current_chain
    payload["delegations"] = []
    requirement = _caller_only_requirement(seed)
    for mutation in (
        "fact_revision",
        "revocation_revision",
        "revoked_at",
        "subject_issuer",
        "subject_id",
    ):
        changed = deepcopy(payload)
        evidence = cast(list[dict[str, object]], changed["revoked_delegations"])[0]
        revocation = cast(list[dict[str, object]], changed["revocations"])[0]
        if mutation == "fact_revision":
            evidence["revision"] = cast(int, evidence["revision"]) + 1
        elif mutation == "revocation_revision":
            evidence["revocation_revision"] = cast(int, evidence["revocation_revision"]) + 1
        elif mutation == "revoked_at":
            evidence["revoked_at"] = (
                datetime.fromisoformat(cast(str, evidence["revoked_at"]))
                + timedelta(microseconds=1)
            ).isoformat()
        elif mutation == "subject_issuer":
            revocation["subject_issuer"] = "https://other-issuer.example.test"
        else:
            revocation["subject_id"] = "other-grant"
        with pytest.raises(FenceUnavailable):
            snapshot_from_payload(seal_snapshot_payload(changed), requirement)


@pytest.mark.asyncio
async def test_requested_revoked_delegation_requires_valid_exact_evidence(
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed, current_chain, payload = await _snapshot_with_one_revoked_unrelated_delegation(
        session_factory,
        identity_scope,
    )
    evidence = cast(list[dict[str, object]], deepcopy(payload["revoked_delegations"]))[0]
    revoked_chain = (replace(current_chain[0], grant_ref=REVOKED_UNRELATED_REF),)
    requirement = _requirement(seed, revoked_chain)

    unknown_state = deepcopy(payload)
    unknown = deepcopy(evidence)
    unknown["state"] = "UNKNOWN"
    unknown_state["delegations"] = [unknown]
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(seal_snapshot_payload(unknown_state), requirement)

    missing_evidence = deepcopy(payload)
    missing_evidence["delegations"] = [deepcopy(evidence)]
    missing_evidence["revoked_delegations"] = []
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(seal_snapshot_payload(missing_evidence), requirement)

    mismatched_requested = deepcopy(payload)
    requested = deepcopy(evidence)
    requested["revision"] = cast(int, requested["revision"]) + 1
    mismatched_requested["delegations"] = [requested]
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(seal_snapshot_payload(mismatched_requested), requirement)
