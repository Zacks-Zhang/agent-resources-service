"""Real identity schema adapters: SessionIdentityFacts GUC fix and PostgresIdentityFence."""

# fmt: off
from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from integration.app import runtime as harness
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.composition import run_expand_migrations
from ars.composition.identity import PostgresIdentityFence
from ars.domains.memory.api import auth as memory_auth
from ars.domains.memory.domain.errors import AuthenticationRequired
from ars.kernel import identity as kid
from ars.kernel.identity import fence as kf
from ars.kernel.identity.gate_ports import IdentityFencePort

_DIGEST = "sha256:" + "a" * 64

@pytest.fixture(scope="module", autouse=True)
def _migrated(appwire_postgres: harness.AppwirePostgres) -> None:
    run_expand_migrations(appwire_postgres.settings())

def _caller(tenant_id: str, caller_id: str, *,
            not_after: datetime | None = None) -> kid.AuthenticatedCaller:
    scopes = ("memory:admin", "memory:caller")
    return kid.AuthenticatedCaller(tenant_id, caller_id, caller_id, scopes, _DIGEST,
                                   not_after or datetime.now(UTC) + timedelta(hours=1))

def _ids() -> tuple[str, str]:
    suffix = uuid.uuid4().hex
    return f"tenant-{suffix}", f"caller-{suffix}"

def _requirement(tenant_id: str, caller_id: str, now: datetime, *,
                 not_after: datetime | None = None) -> kf.FenceRequirement:
    caller = _caller(tenant_id, caller_id, not_after=not_after)
    context = kid.ActorContext(kid.ActorSource.CALLER_ONLY, None, None, caller_id, None, None,
                               None, (), None, None, None, None, caller.not_after)
    return kf.FenceRequirement(caller, context, caller.scopes, "memory-task-execution-v1", now)

@pytest.mark.asyncio
async def test_kernel_actor_verifier_and_session_identity_facts_use_real_identity_db(
    appwire_postgres: harness.AppwirePostgres,
) -> None:
    tenant_id, caller_id = _ids()
    async with harness.identity_session_factory(appwire_postgres.port) as factory:
        assertion = await harness.seed_memory_actor(
            factory, tenant_id=tenant_id, caller_id=caller_id)
        verifier = memory_auth.KernelActorVerifier.from_factory(factory)
        caller = _caller(tenant_id, caller_id)
        actor = await verifier.verify(assertion, caller, now=datetime.now(UTC))
        facts = memory_auth.SessionIdentityFacts(factory)
        signing_key = await facts.get_signing_key(
            caller, harness.MEMORY_ISSUER, harness.MEMORY_KEY_ID)
        session = await facts.get_session(caller, kid.SessionIdentity(
            harness.MEMORY_SESSION_ISSUER, harness.MEMORY_SESSION_ID, harness.MEMORY_SESSION_EPOCH))
        delegation = await facts.get_delegation(caller, kid.DelegationEntry(
            "grant-absent", harness.MEMORY_ISSUER, "subject-one", memory_auth.AUDIENCE, _DIGEST,
            datetime.now(UTC) + timedelta(hours=1)))
        issuer_scopes = await facts.get_issuer_scopes(caller, harness.MEMORY_ISSUER)
    assert actor.workspace_id == memory_auth.WORKSPACE_ID
    assert actor.actor_context.source is kid.ActorSource.CALLER_ASSERTION
    assert actor.actor_context.assertion_audience == memory_auth.AUDIENCE
    assert actor.effective_scopes == ("memory:caller",)
    assert actor.authenticated_caller.caller_id == caller_id
    assert signing_key is not None and signing_key.key_id == harness.MEMORY_KEY_ID
    assert signing_key.state.value == "ACTIVE"
    assert session is not None and session.client_id == caller_id
    assert delegation is None
    assert issuer_scopes is not None
    assert issuer_scopes.allowed_scopes == ("memory:admin", "memory:caller")

@pytest.mark.asyncio
async def test_kernel_actor_verifier_rejects_tampered_assertion(
    appwire_postgres: harness.AppwirePostgres,
) -> None:
    tenant_id, caller_id = _ids()
    async with harness.identity_session_factory(appwire_postgres.port) as factory:
        assertion = await harness.seed_memory_actor(
            factory, tenant_id=tenant_id, caller_id=caller_id)
        tampered = assertion[:-2] + ("AA" if not assertion.endswith("AA") else "BB")
        with pytest.raises(AuthenticationRequired) as caught:
            await memory_auth.KernelActorVerifier.from_factory(factory).verify(
                tampered, _caller(tenant_id, caller_id), now=datetime.now(UTC))
    message = str(caught.value)
    assert assertion not in message and tenant_id not in message and "T1001" not in message

@pytest.mark.asyncio
async def test_postgres_identity_fence_reads_current_fresh_and_preserves_rejected_semantics(
    appwire_postgres: harness.AppwirePostgres,
) -> None:
    tenant_id, caller_id = _ids()
    now = datetime.now(UTC)
    async with harness.identity_session_factory(appwire_postgres.port) as factory:
        await harness.register_memory_client(factory, tenant_id=tenant_id, caller_id=caller_id)
        fence = PostgresIdentityFence(factory)
        requirement = _requirement(tenant_id, caller_id, now)
        assert isinstance(fence, IdentityFencePort)
        initial = await fence.get_current(requirement, now=now)
        fresh = await fence.fresh_second_read(requirement, initial, now=now)
        expired = _requirement(tenant_id, caller_id, now, not_after=now - timedelta(minutes=1))
        with pytest.raises(kf.FenceRejected):
            await fence.get_current(expired, now=now)
        with pytest.raises(kf.FenceRejected):
            await fence.fresh_second_read(expired, initial, now=now)
    assert initial.snapshot.caller_id == caller_id
    assert initial.snapshot.required_facts == (f"client:{caller_id}",)
    assert initial.snapshot.fence_epoch == 1 and fresh.snapshot.fence_epoch >= 1
    assert initial.snapshot.snapshot_digest.startswith("sha256:")

@pytest.mark.asyncio
async def test_postgres_identity_fence_fails_closed_for_bare_missing_regressed_and_broken_reads(
    appwire_postgres: harness.AppwirePostgres,
) -> None:
    tenant_id, caller_id = _ids()
    now = datetime.now(UTC)
    missing_tenant, missing_caller = _ids()
    unreachable = create_async_engine(harness.runtime_url("identity_app", 1), poolclass=NullPool)
    try:
        async with harness.identity_session_factory(appwire_postgres.port) as factory:
            await harness.register_memory_client(factory, tenant_id=tenant_id, caller_id=caller_id)
            requirement = _requirement(tenant_id, caller_id, now)
            async with factory() as bare_session:
                with pytest.raises(kf.FenceUnavailable):
                    await kf.IdentityFenceRepository(bare_session).get_current(requirement, now=now)
            fence = PostgresIdentityFence(factory)
            initial = await fence.get_current(requirement, now=now)
            with pytest.raises(kf.FenceUnavailable):
                await fence.get_current(_requirement(missing_tenant, missing_caller, now), now=now)
            newer = replace(initial, snapshot=replace(
                initial.snapshot, fence_epoch=initial.snapshot.fence_epoch + 1))
            with pytest.raises(kf.FenceUnavailable):
                await fence.fresh_second_read(requirement, newer, now=now)
        broken = PostgresIdentityFence(async_sessionmaker(unreachable, expire_on_commit=False))
        for read in (broken.get_current(requirement, now=now),
                     broken.fresh_second_read(requirement, initial, now=now)):
            with pytest.raises(kf.FenceUnavailable):
                await read
    finally:
        await unreachable.dispose()
# fmt: on
