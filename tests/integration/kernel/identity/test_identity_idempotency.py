from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from integration.kernel.identity.runtime import IdentityScope, identity_transaction
from integration.kernel.identity.support import (
    ADMIN_SCOPE,
    READ_SCOPE,
    SECOND_REVISION,
    THIRD_REVISION,
    Seed,
    digest,
    operation_id,
    public_key,
    register_successor_key,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.jws import public_key_fingerprint
from ars.kernel.identity.repository import IdentityConflict, IdentityFactKind, IdentityRepository


async def _database_state(
    engine: AsyncEngine,
    scope: IdentityScope,
) -> dict[str, object]:
    async with engine.connect() as connection:
        value = await connection.scalar(
            text(
                "SELECT jsonb_build_object("
                "'clients', (SELECT jsonb_agg(to_jsonb(item) ORDER BY item.client_id) "
                "FROM identity.caller_clients item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'issuer_scopes', (SELECT jsonb_agg(to_jsonb(item) ORDER BY item.issuer) "
                "FROM identity.caller_actor_issuer_scopes item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'signing_keys', (SELECT jsonb_agg(to_jsonb(item) "
                "ORDER BY item.issuer, item.key_id) "
                "FROM identity.caller_actor_signing_keys item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'sessions', (SELECT jsonb_agg(to_jsonb(item) "
                "ORDER BY item.session_issuer, item.session_id) "
                "FROM identity.caller_actor_sessions item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'delegations', (SELECT jsonb_agg(to_jsonb(item) ORDER BY item.grant_ref) "
                "FROM identity.caller_delegations item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'revocations', (SELECT jsonb_agg(to_jsonb(item) "
                "ORDER BY item.fence_epoch, item.revocation_id) "
                "FROM identity.caller_revocations item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'fence', (SELECT to_jsonb(item) "
                "FROM identity.caller_task_authorization_fences item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id), "
                "'audit', (SELECT jsonb_agg(to_jsonb(item) "
                "ORDER BY item.created_at, item.audit_id) "
                "FROM identity.identity_security_audit item "
                "WHERE item.tenant_id = :tenant_id AND item.caller_id = :caller_id)"
                ")"
            ),
            {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id},
        )
    assert isinstance(value, dict)
    return value


def _rotate_session_params(seed: Seed, operation: object) -> dict[str, object]:
    not_before = datetime.now(UTC) - timedelta(minutes=1)
    return {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "session_issuer": seed.session_issuer,
        "session_id": seed.session_id,
        "session_epoch": "epoch-idempotent",
        "client_id": seed.client_id,
        "signing_key_issuer": seed.issuer,
        "signing_key_id": "key-one",
        "not_before": not_before,
        "not_after": not_before + timedelta(hours=1),
        "operation_id": operation,
        "evidence_digest": digest("rotate-session-idempotent"),
    }


async def _call_rotate_session(
    session_factory: async_sessionmaker[AsyncSession],
    scope: IdentityScope,
    params: dict[str, object],
) -> int:
    async with identity_transaction(session_factory, scope) as session:
        return await IdentityRepository(session).rotate_session(**params)


async def _call_command(
    session_factory: async_sessionmaker[AsyncSession],
    scope: IdentityScope,
    command: str,
    params: dict[str, object],
) -> int:
    async with identity_transaction(session_factory, scope) as session:
        repository = IdentityRepository(session)
        if command == "revoke_identity_fact":
            command_params = dict(params)
            subject_kind = command_params.pop("subject_kind")
            assert isinstance(subject_kind, IdentityFactKind)
            return await repository.revoke_fact(subject_kind=subject_kind, **command_params)
        return await getattr(repository, command)(**params)


@pytest.mark.asyncio
async def test_rotate_session_operation_binds_every_effective_parameter(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    params = _rotate_session_params(seed, operation_id())

    assert await _call_rotate_session(session_factory, identity_scope, params) == SECOND_REVISION
    unchanged = await _database_state(administrator_engine, identity_scope)
    assert await _call_rotate_session(session_factory, identity_scope, params) == SECOND_REVISION
    assert await _database_state(administrator_engine, identity_scope) == unchanged

    not_before = params["not_before"]
    not_after = params["not_after"]
    assert isinstance(not_before, datetime) and isinstance(not_after, datetime)
    changes = {
        "session_issuer": "https://other-sessions.example.test",
        "session_id": "session-other",
        "session_epoch": "epoch-other",
        "client_id": "client-other",
        "signing_key_issuer": "https://other-keys.example.test",
        "signing_key_id": "key-other",
        "not_before": not_before + timedelta(microseconds=1),
        "not_after": not_after + timedelta(microseconds=1),
        "evidence_digest": digest("different-operation-evidence"),
    }
    for field, changed_value in changes.items():
        with pytest.raises(IdentityConflict):
            await _call_rotate_session(
                session_factory,
                identity_scope,
                params | {field: changed_value},
            )
        assert await _database_state(administrator_engine, identity_scope) == unchanged


@pytest.mark.asyncio
async def test_register_operation_binds_scope_and_evidence(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    operation = operation_id()
    params: dict[str, object] = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "issuer": "https://registered.example.test",
        "scopes": [READ_SCOPE],
        "scope_digest": scope_set_digest([READ_SCOPE]),
        "not_before": seed.not_before,
        "not_after": seed.not_after,
        "operation_id": operation,
        "evidence_digest": digest("register-issuer-idempotent"),
    }
    assert (
        await _call_command(
            session_factory,
            identity_scope,
            "register_issuer_scope",
            dict(params),
        )
        == 1
    )
    unchanged = await _database_state(administrator_engine, identity_scope)
    assert (
        await _call_command(
            session_factory,
            identity_scope,
            "register_issuer_scope",
            dict(params),
        )
        == 1
    )
    assert await _database_state(administrator_engine, identity_scope) == unchanged
    with pytest.raises(IdentityConflict):
        await _call_command(
            session_factory,
            identity_scope,
            "register_issuer_scope",
            params | {"scopes": [ADMIN_SCOPE], "scope_digest": scope_set_digest([ADMIN_SCOPE])},
        )
    assert await _database_state(administrator_engine, identity_scope) == unchanged


@pytest.mark.asyncio
async def test_key_retirement_binds_evidence(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    params: dict[str, object] = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "issuer": seed.issuer,
        "key_id": "key-one",
        "operation_id": operation_id(),
        "evidence_digest": digest("retire-key-idempotent"),
    }
    assert (
        await _call_command(session_factory, identity_scope, "retire_signing_key", params)
        == SECOND_REVISION
    )
    unchanged = await _database_state(administrator_engine, identity_scope)
    assert (
        await _call_command(session_factory, identity_scope, "retire_signing_key", params)
        == SECOND_REVISION
    )
    assert await _database_state(administrator_engine, identity_scope) == unchanged
    with pytest.raises(IdentityConflict):
        await _call_command(
            session_factory,
            identity_scope,
            "retire_signing_key",
            params | {"evidence_digest": digest("different-retirement-evidence")},
        )
    assert await _database_state(administrator_engine, identity_scope) == unchanged


@pytest.mark.asyncio
async def test_delegation_key_rotation_binds_key_and_evidence(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    material = public_key("idempotent-rotation-key")
    fingerprint = public_key_fingerprint(material)
    await register_successor_key(
        session_factory,
        seed,
        key_id="key-idempotent",
        public_material=material,
        fingerprint=fingerprint,
    )
    params: dict[str, object] = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "grant_ref": seed.grant_ref,
        "delegation_key_issuer": seed.issuer,
        "delegation_key_id": "key-idempotent",
        "delegation_key_fingerprint": fingerprint,
        "operation_id": operation_id(),
        "evidence_digest": digest("rotate-delegation-idempotent"),
    }
    assert (
        await _call_command(session_factory, identity_scope, "rotate_delegation_key", params)
        == SECOND_REVISION
    )
    unchanged = await _database_state(administrator_engine, identity_scope)
    assert (
        await _call_command(session_factory, identity_scope, "rotate_delegation_key", params)
        == SECOND_REVISION
    )
    assert await _database_state(administrator_engine, identity_scope) == unchanged
    with pytest.raises(IdentityConflict):
        await _call_command(
            session_factory,
            identity_scope,
            "rotate_delegation_key",
            params | {"evidence_digest": digest("different-delegation-evidence")},
        )
    assert await _database_state(administrator_engine, identity_scope) == unchanged


@pytest.mark.asyncio
async def test_revocation_binds_reason_and_evidence(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    params: dict[str, object] = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "subject_kind": IdentityFactKind.SIGNING_KEY,
        "subject_issuer": seed.issuer,
        "subject_id": "key-one",
        "reason_code": "KEY_COMPROMISE",
        "operation_id": operation_id(),
        "evidence_digest": digest("revoke-key-idempotent"),
    }
    assert (
        await _call_command(session_factory, identity_scope, "revoke_identity_fact", dict(params))
        == SECOND_REVISION
    )
    unchanged = await _database_state(administrator_engine, identity_scope)
    assert (
        await _call_command(session_factory, identity_scope, "revoke_identity_fact", dict(params))
        == SECOND_REVISION
    )
    assert await _database_state(administrator_engine, identity_scope) == unchanged
    with pytest.raises(IdentityConflict):
        await _call_command(
            session_factory,
            identity_scope,
            "revoke_identity_fact",
            params | {"reason_code": "KEY_RETIRED"},
        )
    assert await _database_state(administrator_engine, identity_scope) == unchanged


@pytest.mark.asyncio
async def test_revocation_replay_returns_original_audit_fence_epoch(
    session_factory: async_sessionmaker[AsyncSession],
    administrator_engine: AsyncEngine,
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    successor = public_key("revocation-replay-key")
    await register_successor_key(
        session_factory,
        seed,
        key_id="key-two",
        public_material=successor,
        fingerprint=public_key_fingerprint(successor),
    )
    first: dict[str, object] = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "subject_kind": IdentityFactKind.SIGNING_KEY,
        "subject_issuer": seed.issuer,
        "subject_id": "key-one",
        "reason_code": "KEY_COMPROMISE",
        "operation_id": operation_id(),
        "evidence_digest": digest("revoke-key-one-replay"),
    }
    second = first | {
        "subject_id": "key-two",
        "operation_id": operation_id(),
        "evidence_digest": digest("revoke-key-two-replay"),
    }
    assert (
        await _call_command(session_factory, identity_scope, "revoke_identity_fact", dict(first))
        == SECOND_REVISION
    )
    assert (
        await _call_command(session_factory, identity_scope, "revoke_identity_fact", dict(second))
        == THIRD_REVISION
    )
    unchanged = await _database_state(administrator_engine, identity_scope)
    assert (
        await _call_command(session_factory, identity_scope, "revoke_identity_fact", dict(first))
        == SECOND_REVISION
    )
    assert await _database_state(administrator_engine, identity_scope) == unchanged
