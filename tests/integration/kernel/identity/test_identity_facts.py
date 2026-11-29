from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from integration.kernel.identity.runtime import (
    IdentityScope,
    identity_transaction,
    set_identity_scope,
)
from integration.kernel.identity.support import (
    ADMIN_SCOPE,
    AGENT_ID,
    AUDIENCE,
    CLIENT_ID,
    FIRST_REVISION,
    GRANT_REF,
    READ_SCOPE,
    REVOKED_AUDIT_COUNT,
    SECOND_REVISION,
    SESSION_ISSUER,
    WORKSPACE,
    digest,
    get_snapshot,
    operation_id,
    public_key,
    register_successor_key,
    retire_key,
    revoke_key,
    rotate_delegation_key,
    rotate_issuer_scope,
    rotate_session,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ars.kernel.identity.facts import SessionMode
from ars.kernel.identity.jws import public_key_fingerprint
from ars.kernel.identity.repository import (
    IdentityFactRejected,
    IdentityRepository,
)


def sqlstate(error: DBAPIError) -> str | None:
    return getattr(error.orig, "sqlstate", getattr(error.orig, "pgcode", None))


@pytest.mark.asyncio
async def test_scope_argument_must_equal_trusted_transaction_context(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    other = IdentityScope(identity_scope.tenant_id, "caller-forged")
    async with session_factory() as session, session.begin():
        await set_identity_scope(session, other)
        with pytest.raises(DBAPIError) as mismatch:
            async with session.begin_nested():
                await session.scalar(
                    text(
                        "SELECT identity.get_current_snapshot("
                        ":tenant_id, :caller_id, :client_id, "
                        "CAST(:delegation_grant_refs AS text[]))"
                    ),
                    {
                        "tenant_id": identity_scope.tenant_id,
                        "caller_id": identity_scope.caller_id,
                        "client_id": CLIENT_ID,
                        "delegation_grant_refs": [],
                    },
                )
    assert sqlstate(mismatch.value) == "T1001"
    assert "caller-forged" not in str(mismatch.value)

    async with session_factory() as session, session.begin():
        with pytest.raises(DBAPIError) as missing:
            await session.scalar(
                text(
                    "SELECT identity.get_current_snapshot("
                    ":tenant_id, :caller_id, :client_id, "
                    "CAST(:delegation_grant_refs AS text[]))"
                ),
                {
                    "tenant_id": identity_scope.tenant_id,
                    "caller_id": identity_scope.caller_id,
                    "client_id": CLIENT_ID,
                    "delegation_grant_refs": [],
                },
            )
    assert sqlstate(missing.value) == "T1001"


@pytest.mark.asyncio
async def test_rls_and_table_privileges_deny_cross_scope_access(
    session_factory: async_sessionmaker[AsyncSession],
    migrator_engine: AsyncEngine,
    application_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    other_scope = IdentityScope(identity_scope.tenant_id, "caller-other")
    seed_identity_factory = async_sessionmaker(migrator_engine, expire_on_commit=False)
    await seed_identity(seed_identity_factory, identity_scope)
    await seed_identity(seed_identity_factory, other_scope)

    async with identity_transaction(seed_identity_factory, identity_scope) as session:
        visible = await session.scalar(
            text("SELECT count(*) FROM identity.caller_actor_signing_keys")
        )
        updated = await session.scalar(
            text(
                "WITH changed AS ("
                "UPDATE identity.caller_actor_signing_keys SET updated_at = updated_at "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id RETURNING 1"
                ") SELECT count(*) FROM changed"
            ),
            {"tenant_id": other_scope.tenant_id, "caller_id": other_scope.caller_id},
        )
        deleted = await session.scalar(
            text(
                "WITH changed AS ("
                "DELETE FROM identity.caller_delegations "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id RETURNING 1"
                ") SELECT count(*) FROM changed"
            ),
            {"tenant_id": other_scope.tenant_id, "caller_id": other_scope.caller_id},
        )
        with pytest.raises(DBAPIError) as cross_insert:
            async with session.begin_nested():
                await session.execute(
                    text(
                        "INSERT INTO identity.caller_clients "
                        "(tenant_id, caller_id, client_id, scopes, scope_digest) "
                        "VALUES (:tenant_id, :caller_id, 'forged', ARRAY['resources:read'], "
                        ":scope_digest)"
                    ),
                    {
                        "tenant_id": other_scope.tenant_id,
                        "caller_id": other_scope.caller_id,
                        "scope_digest": digest("forged-client"),
                    },
                )
        assert sqlstate(cross_insert.value) == "42501"
    assert visible == 1
    assert updated == 0
    assert deleted == 0

    async with seed_identity_factory() as session, session.begin():
        assert (
            await session.scalar(text("SELECT count(*) FROM identity.caller_actor_signing_keys"))
            == 0
        )

    for table in (
        "caller_clients",
        "caller_actor_signing_keys",
        "caller_actor_sessions",
        "caller_delegations",
        "caller_revocations",
        "identity_security_audit",
    ):
        for privilege, statement in (
            ("SELECT", f"SELECT count(*) FROM identity.{table}"),
            ("DELETE", f"DELETE FROM identity.{table}"),
            ("UPDATE", f"UPDATE identity.{table} SET tenant_id = tenant_id"),
        ):
            async with application_engine.connect() as connection:
                with pytest.raises(DBAPIError) as denied:
                    await connection.execute(text(statement))
                assert sqlstate(denied.value) == "42501", (table, privilege)


@pytest.mark.asyncio
async def test_snapshot_does_not_promote_a_self_reported_client_id(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    await seed_identity(session_factory, identity_scope)
    async with identity_transaction(session_factory, identity_scope) as session:
        snapshot = await session.scalar(
            text(
                "SELECT identity.get_current_snapshot("
                ":tenant_id, :caller_id, :client_id, "
                "CAST(:delegation_grant_refs AS text[]))"
            ),
            {
                "tenant_id": identity_scope.tenant_id,
                "caller_id": identity_scope.caller_id,
                "client_id": "forged-client",
                "delegation_grant_refs": [GRANT_REF],
            },
        )
    assert snapshot["requested_client_id"] == "forged-client"
    assert snapshot["client"] is None
    assert [client["client_id"] for client in snapshot["clients"]] == [CLIENT_ID]


@pytest.mark.asyncio
async def test_key_and_delegation_rotation_preserve_owner_but_session_epoch_fences_old_owner(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    next_material = public_key("key-v2")
    next_fingerprint = public_key_fingerprint(next_material)

    assert await rotate_issuer_scope(session_factory, seed) == SECOND_REVISION
    assert (
        await register_successor_key(
            session_factory,
            seed,
            key_id="key-two",
            public_material=next_material,
            fingerprint=next_fingerprint,
        )
        == FIRST_REVISION
    )
    assert await retire_key(session_factory, seed, key_id="key-one") == SECOND_REVISION
    assert (
        await rotate_delegation_key(
            session_factory,
            seed,
            fingerprint=next_fingerprint,
            key_id="key-two",
        )
        == SECOND_REVISION
    )
    assert (
        await rotate_session(
            session_factory,
            seed,
            epoch="epoch-two",
            key_id="key-two",
        )
        == SECOND_REVISION
    )

    snapshot = await get_snapshot(session_factory, identity_scope)
    keys = {key["key_id"]: key for key in snapshot["signing_keys"]}
    session = snapshot["sessions"][0]
    delegation = snapshot["delegations"][0]
    assert snapshot["client"]["client_id"] == CLIENT_ID
    assert snapshot["requested_client_id"] == CLIENT_ID
    assert snapshot["clients"][0]["client_id"] == CLIENT_ID
    assert snapshot["clients"][0]["scopes"] == [ADMIN_SCOPE, READ_SCOPE]
    assert snapshot["issuer_scopes"][0]["revision"] == SECOND_REVISION
    assert snapshot["issuer_scopes"][0]["allowed_scopes"] == [ADMIN_SCOPE, READ_SCOPE]
    assert keys["key-one"]["issuer"] == keys["key-two"]["issuer"] == seed.issuer
    assert keys["key-one"]["state"] == "RETIRING"
    assert keys["key-one"]["revision"] == SECOND_REVISION
    assert keys["key-two"]["state"] == "ACTIVE"
    assert keys["key-two"]["revision"] == FIRST_REVISION
    assert keys["key-two"]["key_fingerprint"] == next_fingerprint
    assert delegation["verification_key_id"] == "key-two"
    assert delegation["verification_key_fingerprint"] == next_fingerprint
    assert delegation["verification_key_revision"] == FIRST_REVISION
    assert delegation["verification_key_state"] == "ACTIVE"
    assert delegation["revision"] == SECOND_REVISION
    assert delegation["subject"] == "subject-one"
    assert session["signing_key_id"] == "key-two"
    assert session["session"]["issuer"] == seed.session_issuer
    assert session["session"]["id"] == seed.session_id
    assert session["session"]["epoch"] == "epoch-two"
    assert session["revision"] == SECOND_REVISION
    assert snapshot["fence"]["fence_epoch"] == SECOND_REVISION
    assert snapshot["revocations"][0]["reason_code"] == "SESSION_ROTATED"
    assert snapshot["revocations"][0]["subject_id"] == "session-one"
    assert snapshot["revocations"][0]["session_id"] == "session-one"
    assert snapshot["revocations"][0]["session_epoch"] == "epoch-one"


@pytest.mark.asyncio
async def test_session_rotation_revocation_requires_explicit_coordinates(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    async with administrator_engine.begin() as connection:
        with pytest.raises(DBAPIError) as missing_coordinates:
            await connection.execute(
                text(
                    "INSERT INTO identity.caller_revocations ("
                    "tenant_id, caller_id, subject_kind, subject_issuer, subject_id, "
                    "fact_revision, fence_epoch, reason_code, evidence_digest"
                    ") VALUES ("
                    ":tenant_id, :caller_id, 'SESSION', :session_issuer, :session_id, "
                    "2, 2, 'SESSION_ROTATED', :evidence_digest)"
                ),
                {
                    "tenant_id": seed.scope.tenant_id,
                    "caller_id": seed.scope.caller_id,
                    "session_issuer": seed.session_issuer,
                    "session_id": seed.session_id,
                    "evidence_digest": digest("rotation-without-coordinates"),
                },
            )
    assert sqlstate(missing_coordinates.value) == "23514"


@pytest.mark.asyncio
async def test_revoke_is_terminal_and_idempotent(
    session_factory: async_sessionmaker[AsyncSession],
    migrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)

    assert await revoke_key(session_factory, seed) == SECOND_REVISION
    assert await revoke_key(session_factory, seed) == SECOND_REVISION

    snapshot = await get_snapshot(session_factory, identity_scope)
    assert snapshot["signing_keys"][0]["state"] == "REVOKED"
    assert snapshot["signing_keys"][0]["revision"] == SECOND_REVISION
    assert snapshot["fence"]["fence_epoch"] == SECOND_REVISION
    assert len(snapshot["revocations"]) == 1
    migrator_factory = async_sessionmaker(migrator_engine, expire_on_commit=False)
    async with identity_transaction(migrator_factory, identity_scope) as session:
        audit_count = await session.scalar(
            text("SELECT count(*) FROM identity.identity_security_audit")
        )
    assert audit_count == REVOKED_AUDIT_COUNT


@pytest.mark.asyncio
async def test_direct_sql_hits_constraints_and_append_only_guards(
    session_factory: async_sessionmaker[AsyncSession],
    migrator_engine: AsyncEngine,
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    await revoke_key(session_factory, seed)
    migrator_factory = async_sessionmaker(migrator_engine, expire_on_commit=False)

    async with identity_transaction(migrator_factory, identity_scope) as session:
        with pytest.raises(DBAPIError) as invalid_scope:
            async with session.begin_nested():
                await session.execute(
                    text(
                        "INSERT INTO identity.caller_clients "
                        "(tenant_id, caller_id, client_id, scopes, scope_digest) "
                        "VALUES (:tenant_id, :caller_id, 'bad-order', "
                        "ARRAY[CAST(:read_scope AS text), CAST(:admin_scope AS text)], "
                        ":scope_digest)"
                    ),
                    {
                        "tenant_id": identity_scope.tenant_id,
                        "caller_id": identity_scope.caller_id,
                        "read_scope": READ_SCOPE,
                        "admin_scope": ADMIN_SCOPE,
                        "scope_digest": digest("invalid-order"),
                    },
                )
    assert sqlstate(invalid_scope.value) == "23514"

    async with administrator_engine.begin() as connection:
        with pytest.raises(DBAPIError) as immutable_public_key:
            await connection.execute(
                text(
                    "UPDATE identity.caller_actor_signing_keys "
                    "SET public_key = :public_key, key_fingerprint = :fingerprint, "
                    "revision = revision + 1 "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {
                    "tenant_id": identity_scope.tenant_id,
                    "caller_id": identity_scope.caller_id,
                    "public_key": public_key("in-place-replacement"),
                    "fingerprint": digest("in-place-replacement"),
                },
            )
    assert sqlstate(immutable_public_key.value) == "T1002"

    async with administrator_engine.begin() as connection:
        with pytest.raises(DBAPIError) as revival:
            await connection.execute(
                text(
                    "UPDATE identity.caller_actor_signing_keys "
                    "SET state = 'ACTIVE', revision = revision + 1, "
                    "revocation_revision = 0, revoked_at = NULL "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
            )
    assert sqlstate(revival.value) == "T1002"

    async with administrator_engine.begin() as connection:
        with pytest.raises(DBAPIError) as append_only:
            await connection.execute(
                text(
                    "UPDATE identity.caller_revocations SET reason_code = 'ADMIN_REVOKE' "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
            )
    assert sqlstate(append_only.value) == "T1002"

    async with administrator_engine.begin() as connection:
        with pytest.raises(DBAPIError) as missing_revocation:
            await connection.execute(
                text(
                    "UPDATE identity.caller_delegations "
                    "SET state = 'REVOKED', revision = revision + 1, "
                    "revocation_revision = revision + 1, revoked_at = :now "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {
                    "tenant_id": identity_scope.tenant_id,
                    "caller_id": identity_scope.caller_id,
                    "now": datetime.now(UTC),
                },
            )
    assert sqlstate(missing_revocation.value) == "T1002"

    async with administrator_engine.begin() as connection:
        with pytest.raises(DBAPIError) as fake_fence:
            await connection.execute(
                text(
                    "UPDATE identity.caller_task_authorization_fences "
                    "SET fence_epoch = fence_epoch + 1 "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                ),
                {"tenant_id": identity_scope.tenant_id, "caller_id": identity_scope.caller_id},
            )
    assert sqlstate(fake_fence.value) == "T1002"


@pytest.mark.asyncio
async def test_client_id_is_not_a_trusted_scope_parameter(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    async with session_factory() as session, session.begin():
        await set_identity_scope(session, identity_scope)
        with pytest.raises(DBAPIError) as forged:
            async with session.begin_nested():
                await session.scalar(
                    text(
                        "SELECT identity.register_client("
                        ":tenant_id, :caller_id, :forged_client, "
                        "ARRAY['resources:read'], :scope_digest, :operation_id, :evidence)"
                    ),
                    {
                        "tenant_id": seed.scope.tenant_id,
                        "caller_id": seed.scope.caller_id,
                        "forged_client": CLIENT_ID,
                        "scope_digest": digest("forged-duplicate"),
                        "operation_id": operation_id(),
                        "evidence": digest("forged-duplicate-evidence"),
                    },
                )
    assert sqlstate(forged.value) == "23505"


@pytest.mark.asyncio
async def test_raw_compact_jws_cannot_be_stored_as_public_key_material(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    compact_jws = (
        "eyJhbGciOiJFZERTQSJ9."
        "c2VjcmV0LXRva2VuLXZhbHVlLXRoYXQtbXVzdC1ub3QtbGVhay1pbi1lcnJvcnM."
        "c2lnbmF0dXJl"
    )
    now = datetime.now(UTC)
    async with identity_transaction(session_factory, identity_scope) as session:
        with pytest.raises(IdentityFactRejected) as rejected:
            await IdentityRepository(session).register_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=seed.issuer,
                key_id="raw-jws-key",
                public_key=compact_jws,
                key_fingerprint=digest("raw-jws"),
                allowed_client_ids=[CLIENT_ID],
                allowed_audiences=[AUDIENCE],
                allowed_workspaces=[WORKSPACE],
                allowed_end_user_issuers=["https://users.example.test"],
                allowed_agent_ids=[AGENT_ID],
                allowed_agent_scopes=[READ_SCOPE],
                allowed_session_issuers=[SESSION_ISSUER],
                session_mode=SessionMode.CALLER_ASSERTED,
                not_before=now - timedelta(minutes=1),
                not_after=now + timedelta(minutes=30),
                operation_id=operation_id(),
                evidence_digest=digest("raw-jws"),
            )
    assert compact_jws not in str(rejected.value)
