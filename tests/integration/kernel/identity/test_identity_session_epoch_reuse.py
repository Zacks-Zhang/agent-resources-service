from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from integration.kernel.identity.identity_steps import (
    AuthorizationInputs,
    CountingLookup,
    _actor,
    _authorize_on_new_connection,
    _create_request,
    _policy,
)
from integration.kernel.identity.runtime import (
    IdentityPostgres,
    IdentityScope,
    identity_transaction,
)
from integration.kernel.identity.support import (
    SECOND_REVISION,
    digest,
    get_snapshot,
    operation_id,
    seed_identity,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ars.kernel.identity.fence import (
    FenceRejected,
    FenceRequirement,
    seal_snapshot_payload,
    snapshot_from_payload,
)
from ars.kernel.identity.gate_ports import AuthenticationRequired
from ars.kernel.identity.repository import IdentityConflict, IdentityRepository

HTTP_UNAUTHORIZED = 401


@pytest.mark.asyncio
async def test_session_epoch_used_by_rotation_cannot_be_reused(
    identity_postgres: IdentityPostgres,
    administrator_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    now = datetime.now(UTC)
    rotation = {
        "tenant_id": seed.scope.tenant_id,
        "caller_id": seed.scope.caller_id,
        "session_issuer": seed.session_issuer,
        "session_id": seed.session_id,
        "client_id": seed.client_id,
        "signing_key_issuer": seed.issuer,
        "signing_key_id": "key-one",
        "not_before": now - timedelta(minutes=1),
        "not_after": now + timedelta(hours=1),
    }
    async with identity_transaction(session_factory, identity_scope) as session:
        await IdentityRepository(session).rotate_session(
            **rotation,
            session_epoch="epoch-two",
            operation_id=operation_id(),
            evidence_digest=digest("rotation-e1-e2"),
        )
    with pytest.raises(IdentityConflict):
        async with identity_transaction(session_factory, identity_scope) as session:
            await IdentityRepository(session).rotate_session(
                **rotation,
                session_epoch="epoch-one",
                operation_id=operation_id(),
                evidence_digest=digest("rotation-e2-e1"),
            )

    async with administrator_engine.connect() as connection:
        state = await connection.execute(
            text(
                "SELECT session.session_epoch, session.revision, fence.fence_epoch "
                "FROM identity.caller_actor_sessions session "
                "JOIN identity.caller_task_authorization_fences fence USING ("
                "tenant_id, caller_id) "
                "WHERE session.tenant_id = :tenant_id "
                "AND session.caller_id = :caller_id "
                "AND session.session_id = :session_id"
            ),
            {
                "tenant_id": identity_scope.tenant_id,
                "caller_id": identity_scope.caller_id,
                "session_id": seed.session_id,
            },
        )
    assert state.one() == ("epoch-two", SECOND_REVISION, SECOND_REVISION)

    old = _actor(seed, now, session_epoch="epoch-one")
    payload = await get_snapshot(session_factory, identity_scope)
    resurrected = deepcopy(payload)
    session_row = next(
        row for row in resurrected["sessions"] if row["session"]["id"] == seed.session_id
    )
    session_row["session"]["epoch"] = "epoch-one"
    with pytest.raises(FenceRejected):
        snapshot_from_payload(
            seal_snapshot_payload(resurrected),
            FenceRequirement(
                old.authenticated_caller,
                old.actor_context,
                old.effective_scopes,
                "policy-session-reuse",
                now,
            ),
            now=now,
        )
    _, old_error = await _authorize_on_new_connection(
        identity_postgres,
        AuthorizationInputs(
            scope=identity_scope,
            actor=old,
            policy=_policy(old, observed_at=now - timedelta(seconds=1)),
            request=_create_request(),
            lookup=CountingLookup(None),
            now=now,
        ),
    )
    assert isinstance(old_error, AuthenticationRequired)
    assert old_error.status_code == HTTP_UNAUTHORIZED

    current = _actor(seed, now, session_epoch="epoch-two")
    decision, current_error = await _authorize_on_new_connection(
        identity_postgres,
        AuthorizationInputs(
            scope=identity_scope,
            actor=current,
            policy=_policy(current, observed_at=now - timedelta(seconds=1)),
            request=_create_request(),
            lookup=CountingLookup(None),
            now=now,
        ),
    )
    assert current_error is None
    assert decision is not None
