from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from integration.kernel.identity.runtime import IdentityScope, identity_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.jws import public_key_fingerprint

READ_SCOPE = "resources:read"
ADMIN_SCOPE = "resources:admin"
SESSION_ISSUER = "https://sessions.example.test"
SESSION_ID = "session-one"
DELEGATION_ISSUER = "https://delegation.example.test"
GRANT_REF = "grant-one"
CLIENT_ID = "client-one"
AUDIENCE = "https://ars.example.test"
WORKSPACE = "workspace-one"
AGENT_ID = "agent-one"
INITIAL_FENCE_EPOCH = 1
FIRST_REVISION = 1
SECOND_REVISION = 2
THIRD_REVISION = 3
SEED_AUDIT_COUNT = 5
REVOKED_AUDIT_COUNT = 6


def digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def operation_id() -> uuid.UUID:
    return uuid.uuid4()


def public_key(label: str) -> str:
    x = base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).rstrip(b"=").decode()
    return json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":"))


@dataclass(frozen=True)
class Seed:
    scope: IdentityScope
    not_before: datetime
    not_after: datetime
    delegation_expires_at: datetime
    key_fingerprint: str = digest("key-fingerprint-v1")
    key_public_material: str = public_key("key-v1")
    client_id: str = CLIENT_ID
    issuer: str = DELEGATION_ISSUER
    session_issuer: str = SESSION_ISSUER
    session_id: str = SESSION_ID
    grant_ref: str = GRANT_REF


async def _scalar(session: AsyncSession, statement: str, values: dict[str, Any]) -> Any:
    return await session.scalar(text(statement), values)


async def seed_identity(
    factory: async_sessionmaker[AsyncSession],
    scope: IdentityScope,
) -> Seed:
    now = datetime.now(UTC)
    material = public_key("key-v1")
    seed = Seed(
        scope=scope,
        not_before=now - timedelta(minutes=1),
        not_after=now + timedelta(hours=1),
        delegation_expires_at=now + timedelta(hours=1),
        key_fingerprint=public_key_fingerprint(material),
        key_public_material=material,
    )
    async with identity_transaction(factory, scope) as session:
        await _scalar(
            session,
            "SELECT identity.register_client("
            ":tenant_id, :caller_id, :client_id, CAST(:scopes AS text[]), "
            ":scope_digest, :operation_id, :evidence_digest)",
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "client_id": CLIENT_ID,
                "scopes": [ADMIN_SCOPE, READ_SCOPE],
                "scope_digest": scope_set_digest([ADMIN_SCOPE, READ_SCOPE]),
                "operation_id": operation_id(),
                "evidence_digest": digest("register-client"),
            },
        )
        await _scalar(
            session,
            "SELECT identity.register_issuer_scope("
            ":tenant_id, :caller_id, :issuer, CAST(:scopes AS text[]), "
            ":scope_digest, :not_before, :not_after, :operation_id, :evidence_digest)",
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "issuer": DELEGATION_ISSUER,
                "scopes": [ADMIN_SCOPE, READ_SCOPE],
                "scope_digest": scope_set_digest([ADMIN_SCOPE, READ_SCOPE]),
                "not_before": now - timedelta(minutes=1),
                "not_after": now + timedelta(hours=2),
                "operation_id": operation_id(),
                "evidence_digest": digest("register-issuer"),
            },
        )
        await _scalar(
            session,
            "SELECT identity.register_signing_key("
            ":tenant_id, :caller_id, :issuer, 'key-one', :public_key, "
            ":fingerprint, 'EdDSA', CAST(:clients AS text[]), "
            "CAST(:audiences AS text[]), CAST(:workspaces AS text[]), "
            "CAST(:end_user_issuers AS text[]), CAST(:agent_ids AS text[]), "
            "CAST(:agent_scopes AS text[]), CAST(:session_issuers AS text[]), "
            "'CALLER_ASSERTED', :not_before, :not_after, :operation_id, :evidence_digest)",
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "issuer": DELEGATION_ISSUER,
                "public_key": seed.key_public_material,
                "fingerprint": seed.key_fingerprint,
                "clients": [CLIENT_ID],
                "audiences": [AUDIENCE],
                "workspaces": [WORKSPACE],
                "end_user_issuers": ["https://users.example.test"],
                "agent_ids": [AGENT_ID],
                "agent_scopes": [READ_SCOPE],
                "session_issuers": [SESSION_ISSUER],
                "not_before": seed.not_before,
                "not_after": seed.not_after,
                "operation_id": operation_id(),
                "evidence_digest": digest("register-key"),
            },
        )
        await _scalar(
            session,
            "SELECT identity.register_session("
            ":tenant_id, :caller_id, :session_issuer, :session_id, 'epoch-one', "
            ":client_id, :issuer, :key_id, :not_before, :not_after, "
            ":operation_id, :evidence_digest)",
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "session_issuer": SESSION_ISSUER,
                "session_id": SESSION_ID,
                "client_id": CLIENT_ID,
                "issuer": DELEGATION_ISSUER,
                "key_id": "key-one",
                "not_before": seed.not_before,
                "not_after": seed.not_after,
                "operation_id": operation_id(),
                "evidence_digest": digest("register-session"),
            },
        )
        await _scalar(
            session,
            "SELECT identity.register_delegation("
            ":tenant_id, :caller_id, :grant_ref, :issuer, 'subject-one', "
            ":audience, :client_id, CAST(:scopes AS text[]), :scope_digest, "
            ":issuer, 'key-one', :fingerprint, :expires_at, :operation_id, "
            ":evidence_digest)",
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "grant_ref": GRANT_REF,
                "issuer": DELEGATION_ISSUER,
                "audience": AUDIENCE,
                "client_id": CLIENT_ID,
                "scopes": [READ_SCOPE],
                "scope_digest": scope_set_digest([READ_SCOPE]),
                "fingerprint": seed.key_fingerprint,
                "expires_at": seed.delegation_expires_at,
                "operation_id": operation_id(),
                "evidence_digest": digest("register-delegation"),
            },
        )
    return seed


async def get_snapshot(
    factory: async_sessionmaker[AsyncSession],
    scope: IdentityScope,
    *,
    delegation_grant_refs: tuple[str, ...] = (GRANT_REF,),
) -> dict[str, Any]:
    async with identity_transaction(factory, scope) as session:
        snapshot = await session.scalar(
            text(
                "SELECT identity.get_current_snapshot("
                ":tenant_id, :caller_id, :client_id, "
                "CAST(:delegation_grant_refs AS text[]))"
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "client_id": CLIENT_ID,
                "delegation_grant_refs": list(delegation_grant_refs),
            },
        )
    assert isinstance(snapshot, dict)
    return snapshot


async def revoke_key(
    factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    *,
    operation_id_value: uuid.UUID | None = None,
    evidence_digest: str | None = None,
) -> int:
    async with identity_transaction(factory, seed.scope) as session:
        fence_epoch = await revoke_key_in_session(
            session,
            seed,
            operation_id_value=operation_id_value,
            evidence_digest=evidence_digest,
        )
    return fence_epoch


async def revoke_key_in_session(
    session: AsyncSession,
    seed: Seed,
    *,
    operation_id_value: uuid.UUID | None = None,
    evidence_digest: str | None = None,
) -> int:
    fence_epoch = await session.scalar(
        text(
            "SELECT identity.revoke_identity_fact("
            ":tenant_id, :caller_id, 'SIGNING_KEY', :issuer, 'key-one', "
            "'KEY_COMPROMISE', :operation_id, :evidence_digest)"
        ),
        {
            "tenant_id": seed.scope.tenant_id,
            "caller_id": seed.scope.caller_id,
            "issuer": seed.issuer,
            "operation_id": operation_id_value or operation_id(),
            "evidence_digest": evidence_digest or digest("revoke-key"),
        },
    )
    assert isinstance(fence_epoch, int)
    return fence_epoch


async def rotate_issuer_scope(
    factory: async_sessionmaker[AsyncSession],
    seed: Seed,
) -> int:
    now = datetime.now(UTC)
    async with identity_transaction(factory, seed.scope) as session:
        revision = await session.scalar(
            text(
                "SELECT identity.rotate_issuer_scope("
                ":tenant_id, :caller_id, :issuer, CAST(:scopes AS text[]), "
                ":scope_digest, :not_before, :not_after, :operation_id, "
                ":evidence_digest)"
            ),
            {
                "tenant_id": seed.scope.tenant_id,
                "caller_id": seed.scope.caller_id,
                "issuer": seed.issuer,
                "scopes": [ADMIN_SCOPE, READ_SCOPE],
                "scope_digest": scope_set_digest([ADMIN_SCOPE, READ_SCOPE]),
                "not_before": datetime(2020, 1, 1, tzinfo=UTC),
                "not_after": now + timedelta(hours=3),
                "operation_id": operation_id(),
                "evidence_digest": digest("rotate-issuer-scope"),
            },
        )
    assert isinstance(revision, int)
    return revision


async def register_successor_key(
    factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    *,
    key_id: str,
    public_material: str,
    fingerprint: str,
) -> int:
    now = datetime.now(UTC)
    async with identity_transaction(factory, seed.scope) as session:
        revision = await session.scalar(
            text(
                "SELECT identity.register_signing_key("
                ":tenant_id, :caller_id, :issuer, :key_id, :public_key, "
                ":fingerprint, 'EdDSA', CAST(:clients AS text[]), "
                "CAST(:audiences AS text[]), CAST(:workspaces AS text[]), "
                "CAST(:end_user_issuers AS text[]), CAST(:agent_ids AS text[]), "
                "CAST(:agent_scopes AS text[]), CAST(:session_issuers AS text[]), "
                "'CALLER_ASSERTED', :not_before, :not_after, :operation_id, "
                ":evidence_digest)"
            ),
            {
                "tenant_id": seed.scope.tenant_id,
                "caller_id": seed.scope.caller_id,
                "issuer": seed.issuer,
                "key_id": key_id,
                "public_key": public_material,
                "fingerprint": fingerprint,
                "clients": [CLIENT_ID],
                "audiences": [AUDIENCE],
                "workspaces": [WORKSPACE],
                "end_user_issuers": ["https://users.example.test"],
                "agent_ids": [AGENT_ID],
                "agent_scopes": [READ_SCOPE],
                "session_issuers": [SESSION_ISSUER],
                "not_before": now - timedelta(minutes=1),
                "not_after": now + timedelta(minutes=90),
                "operation_id": operation_id(),
                "evidence_digest": digest(f"register-successor-{key_id}"),
            },
        )
    assert isinstance(revision, int)
    return revision


async def retire_key(
    factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    *,
    key_id: str = "key-one",
) -> int:
    async with identity_transaction(factory, seed.scope) as session:
        return await retire_key_in_session(session, seed, key_id=key_id)


async def retire_key_in_session(
    session: AsyncSession,
    seed: Seed,
    *,
    key_id: str = "key-one",
) -> int:
    revision = await session.scalar(
        text(
            "SELECT identity.retire_signing_key("
            ":tenant_id, :caller_id, :issuer, :key_id, :operation_id, "
            ":evidence_digest)"
        ),
        {
            "tenant_id": seed.scope.tenant_id,
            "caller_id": seed.scope.caller_id,
            "issuer": seed.issuer,
            "key_id": key_id,
            "operation_id": operation_id(),
            "evidence_digest": digest(f"retire-{key_id}"),
        },
    )
    assert isinstance(revision, int)
    return revision


async def rotate_delegation_key(
    factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    *,
    fingerprint: str,
    key_id: str = "key-one",
) -> int:
    async with identity_transaction(factory, seed.scope) as session:
        revision = await session.scalar(
            text(
                "SELECT identity.rotate_delegation_key("
                ":tenant_id, :caller_id, :grant_ref, :issuer, :key_id, "
                ":fingerprint, :operation_id, :evidence_digest)"
            ),
            {
                "tenant_id": seed.scope.tenant_id,
                "caller_id": seed.scope.caller_id,
                "grant_ref": seed.grant_ref,
                "issuer": seed.issuer,
                "key_id": key_id,
                "fingerprint": fingerprint,
                "operation_id": operation_id(),
                "evidence_digest": digest("rotate-delegation-key"),
            },
        )
    assert isinstance(revision, int)
    return revision


async def rotate_session(
    factory: async_sessionmaker[AsyncSession],
    seed: Seed,
    *,
    epoch: str,
    key_id: str = "key-one",
    session_id: str | None = None,
) -> int:
    now = datetime.now(UTC)
    async with identity_transaction(factory, seed.scope) as session:
        revision = await session.scalar(
            text(
                "SELECT identity.rotate_session("
                ":tenant_id, :caller_id, :session_issuer, :session_id, :epoch, "
                ":client_id, :issuer, :key_id, :not_before, :not_after, "
                ":operation_id, :evidence_digest)"
            ),
            {
                "tenant_id": seed.scope.tenant_id,
                "caller_id": seed.scope.caller_id,
                "session_issuer": seed.session_issuer,
                "session_id": session_id or seed.session_id,
                "epoch": epoch,
                "client_id": seed.client_id,
                "issuer": seed.issuer,
                "key_id": key_id,
                "not_before": now - timedelta(minutes=1),
                "not_after": now + timedelta(hours=2),
                "operation_id": operation_id(),
                "evidence_digest": digest("rotate-session"),
            },
        )
    assert isinstance(revision, int)
    return revision
