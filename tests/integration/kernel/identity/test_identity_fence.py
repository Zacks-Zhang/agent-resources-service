from __future__ import annotations

import pytest
from integration.kernel.identity.runtime import (
    IdentityScope,
    identity_transaction,
    set_identity_scope,
)
from integration.kernel.identity.support import (
    CLIENT_ID,
    FIRST_REVISION,
    GRANT_REF,
    INITIAL_FENCE_EPOCH,
    SECOND_REVISION,
    SEED_AUDIT_COUNT,
    digest,
    operation_id,
    revoke_key,
    revoke_key_in_session,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker


def sqlstate(error: DBAPIError) -> str | None:
    return getattr(error.orig, "sqlstate", getattr(error.orig, "pgcode", None))


@pytest.mark.asyncio
async def test_revocation_fact_fence_and_audit_roll_back_together(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    failing_evidence = digest("force-audit-failure")
    async with administrator_engine.begin() as connection:
        await connection.execute(
            text(
                "CREATE FUNCTION identity.test_reject_audit() RETURNS trigger "
                "LANGUAGE plpgsql SET search_path = '' AS $test$"
                "BEGIN "
                "RAISE EXCEPTION 'test audit failure' USING ERRCODE = 'XX000'; "
                "END $test$"
            )
        )
        await connection.execute(
            text(
                "CREATE TRIGGER test_reject_audit BEFORE INSERT "
                "ON identity.identity_security_audit FOR EACH ROW "
                "EXECUTE FUNCTION identity.test_reject_audit()"
            )
        )
    try:
        with pytest.raises(DBAPIError) as rejected:
            await revoke_key(
                session_factory,
                seed,
                operation_id_value=operation_id(),
                evidence_digest=failing_evidence,
            )
        assert sqlstate(rejected.value) == "XX000"
    finally:
        async with administrator_engine.begin() as connection:
            await connection.execute(
                text("DROP TRIGGER IF EXISTS test_reject_audit ON identity.identity_security_audit")
            )
            await connection.execute(text("DROP FUNCTION IF EXISTS identity.test_reject_audit()"))

    administrator_factory = async_sessionmaker(administrator_engine, expire_on_commit=False)
    async with identity_transaction(administrator_factory, identity_scope) as session:
        fact = await session.execute(
            text(
                "SELECT state, revision FROM identity.caller_actor_signing_keys "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            {
                "tenant_id": identity_scope.tenant_id,
                "caller_id": identity_scope.caller_id,
                "client_id": CLIENT_ID,
            },
        )
        scope_params = {
            "tenant_id": identity_scope.tenant_id,
            "caller_id": identity_scope.caller_id,
        }
        fence_epoch = await session.scalar(
            text(
                "SELECT fence_epoch FROM identity.caller_task_authorization_fences "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            scope_params,
        )
        revocations = await session.scalar(
            text(
                "SELECT count(*) FROM identity.caller_revocations "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            scope_params,
        )
        audits = await session.scalar(
            text(
                "SELECT count(*) FROM identity.identity_security_audit "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
            ),
            scope_params,
        )
    assert fact.one() == ("ACTIVE", 1)
    assert fence_epoch == INITIAL_FENCE_EPOCH
    assert revocations == 0
    assert audits == SEED_AUDIT_COUNT


@pytest.mark.asyncio
async def test_snapshot_statement_observes_whole_pre_or_post_commit_revocation(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    left = session_factory()
    reader = session_factory()
    try:
        await left.begin()
        await set_identity_scope(left, identity_scope)
        await reader.begin()
        await set_identity_scope(reader, identity_scope)

        assert await revoke_key_in_session(left, seed) == SECOND_REVISION
        before = await reader.scalar(
            text(
                "SELECT identity.get_current_snapshot("
                ":tenant_id, :caller_id, :client_id, "
                "CAST(:delegation_grant_refs AS text[]))"
            ),
            {
                "tenant_id": identity_scope.tenant_id,
                "caller_id": identity_scope.caller_id,
                "client_id": CLIENT_ID,
                "delegation_grant_refs": [GRANT_REF],
            },
        )
        assert before["signing_keys"][0]["state"] == "ACTIVE"
        assert before["signing_keys"][0]["revision"] == FIRST_REVISION
        assert before["fence"]["fence_epoch"] == INITIAL_FENCE_EPOCH
        assert before["revocations"] == []

        await left.commit()
        await reader.rollback()
    finally:
        await reader.close()
        await left.close()

    async with identity_transaction(session_factory, identity_scope) as reader:
        after = await reader.scalar(
            text(
                "SELECT identity.get_current_snapshot("
                ":tenant_id, :caller_id, :client_id, "
                "CAST(:delegation_grant_refs AS text[]))"
            ),
            {
                "tenant_id": identity_scope.tenant_id,
                "caller_id": identity_scope.caller_id,
                "client_id": CLIENT_ID,
                "delegation_grant_refs": [GRANT_REF],
            },
        )
    assert after["signing_keys"][0]["state"] == "REVOKED"
    assert after["signing_keys"][0]["revision"] == SECOND_REVISION
    assert after["fence"]["fence_epoch"] == SECOND_REVISION
    assert len(after["revocations"]) == 1
