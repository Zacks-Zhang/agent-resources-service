from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta

import pytest
from integration.kernel.identity.runtime import (
    IdentityScope,
    identity_transaction,
    set_identity_scope,
)
from integration.kernel.identity.support import (
    INITIAL_FENCE_EPOCH,
    SECOND_REVISION,
    SEED_AUDIT_COUNT,
    THIRD_REVISION,
    Seed,
    digest,
    operation_id,
    retire_key_in_session,
    revoke_key_in_session,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.identity.repository import IdentityRepository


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


def _rotation_params(seed: Seed) -> dict[str, object]:
    now = datetime.now(UTC) - timedelta(minutes=1)
    return {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "session_issuer": seed.session_issuer,
        "session_id": seed.session_id,
        "session_epoch": "epoch-concurrent-operation",
        "client_id": seed.client_id,
        "signing_key_issuer": seed.issuer,
        "signing_key_id": "key-one",
        "not_before": now,
        "not_after": now + timedelta(hours=1),
        "operation_id": operation_id(),
        "evidence_digest": digest("concurrent-operation-rotation"),
    }


@pytest.mark.asyncio
async def test_same_operation_payload_is_idempotent_across_workers(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    params = _rotation_params(seed)
    left = session_factory()
    right = session_factory()
    try:
        await left.begin()
        await right.begin()
        await _scope(left, identity_scope, "identity-operation-left")
        await _scope(right, identity_scope, "identity-operation-right")
        assert await IdentityRepository(left).rotate_session(**params) == SECOND_REVISION
        pending = asyncio.create_task(IdentityRepository(right).rotate_session(**params))
        await _wait_for_lock(administrator_factory, "identity-operation-right")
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
        revision = await session.scalar(
            text(
                "SELECT revision FROM identity.caller_actor_sessions "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
        )
        fence_epoch = await session.scalar(
            text(
                "SELECT fence_epoch FROM identity.caller_task_authorization_fences "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
        )
        revocations = await session.scalar(
            text(
                "SELECT count(*) FROM identity.caller_revocations "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
        )
        audits = await session.scalar(
            text(
                "SELECT count(*) FROM identity.identity_security_audit "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
        )
    assert revision == SECOND_REVISION
    assert fence_epoch == SECOND_REVISION
    assert revocations == INITIAL_FENCE_EPOCH
    assert audits == SEED_AUDIT_COUNT + 1
