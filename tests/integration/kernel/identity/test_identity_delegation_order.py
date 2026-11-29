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
from ars.kernel.identity.jws import public_key_fingerprint
from ars.kernel.identity.models import ActorContext, ActorSource
from ars.kernel.identity.primitives import (
    Agent,
    AuthenticatedCaller,
    DelegationEntry,
    EndUser,
    SessionIdentity,
)
from ars.kernel.identity.repository import IdentityRepository

CHAIN_REFS = ("grant-z", "grant-m", "grant-a")
CHAIN_ISSUERS = (
    "https://delegation.example.test",
    "https://delegation-two.example.test",
    "https://delegation-three.example.test",
)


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
