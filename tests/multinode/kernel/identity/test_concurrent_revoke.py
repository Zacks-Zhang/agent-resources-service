from __future__ import annotations

import asyncio
import time

import pytest
from integration.kernel.identity.runtime import (
    IdentityScope,
    identity_transaction,
    set_identity_scope,
)
from integration.kernel.identity.support import (
    INITIAL_FENCE_EPOCH,
    SECOND_REVISION,
    THIRD_REVISION,
    retire_key_in_session,
    revoke_key_in_session,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker


async def _scope(session: AsyncSession, scope: IdentityScope, name: str) -> None:
    await set_identity_scope(session, scope)
    await session.execute(
        text("SELECT set_config('application_name', :name, true)"), {"name": name}
    )


async def _wait_for_lock(factory: async_sessionmaker[AsyncSession], application_name: str) -> None:
    deadline = time.monotonic() + 10
    observed = False
    async with factory() as observer:
        while time.monotonic() < deadline:
            observed = bool(
                await observer.scalar(
                    text(
                        "SELECT EXISTS ("
                        "SELECT 1 FROM pg_stat_activity "
                        "WHERE application_name = :application_name "
                        "AND usename = 'identity_app' AND wait_event_type = 'Lock'"
                        ")"
                    ),
                    {"application_name": application_name},
                )
            )
            if observed:
                return
            await asyncio.sleep(0.01)
    assert observed, f"{application_name} never reached a PostgreSQL lock wait"


@pytest.mark.asyncio
async def test_concurrent_revocations_advance_one_fence_epoch(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    left = session_factory()
    right = session_factory()
    try:
        await left.begin()
        await right.begin()
        await _scope(left, identity_scope, "identity-revoke-left")
        await _scope(right, identity_scope, "identity-revoke-right")
        assert await revoke_key_in_session(left, seed) == SECOND_REVISION
        pending = asyncio.create_task(revoke_key_in_session(right, seed))
        await _wait_for_lock(administrator_factory, "identity-revoke-right")
        assert not pending.done()
        await left.commit()
        assert await asyncio.wait_for(pending, timeout=10) == SECOND_REVISION
        await right.commit()
    finally:
        await left.rollback()
        await right.rollback()
        await left.close()
        await right.close()

    async with identity_transaction(administrator_factory, identity_scope) as session:
        key = await session.execute(
            text(
                "SELECT state, revision FROM identity.caller_actor_signing_keys "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
        )
        fence_epoch = await session.scalar(
            text("SELECT fence_epoch FROM identity.caller_task_authorization_fences")
        )
        revocations = await session.scalar(text("SELECT count(*) FROM identity.caller_revocations"))
        audits = await session.scalar(
            text(
                "SELECT count(*) FROM identity.identity_security_audit "
                "WHERE event_kind = 'FACT_REVOKED'"
            )
        )
    assert key.one() == ("REVOKED", SECOND_REVISION)
    assert fence_epoch == SECOND_REVISION
    assert revocations == INITIAL_FENCE_EPOCH
    assert audits == INITIAL_FENCE_EPOCH


@pytest.mark.asyncio
async def test_key_retirement_and_revocation_serialize_through_primary_fence(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    left = session_factory()
    right = session_factory()
    try:
        await left.begin()
        await right.begin()
        await _scope(left, identity_scope, "identity-retire-left")
        await _scope(right, identity_scope, "identity-revoke-after-retire")
        assert await retire_key_in_session(left, seed) == SECOND_REVISION
        pending = asyncio.create_task(revoke_key_in_session(right, seed))
        await _wait_for_lock(administrator_factory, "identity-revoke-after-retire")
        assert not pending.done()
        await left.commit()
        assert await asyncio.wait_for(pending, timeout=10) == SECOND_REVISION
        await right.commit()
    finally:
        await left.rollback()
        await right.rollback()
        await left.close()
        await right.close()

    async with identity_transaction(administrator_factory, identity_scope) as session:
        key = await session.execute(
            text(
                "SELECT state, revision FROM identity.caller_actor_signing_keys "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
        )
        fence_epoch = await session.scalar(
            text("SELECT fence_epoch FROM identity.caller_task_authorization_fences")
        )
    assert key.one() == ("REVOKED", THIRD_REVISION)
    assert fence_epoch == SECOND_REVISION
