from __future__ import annotations

import json
from typing import Any, cast

import pytest
from contract.plugin_trust.test_trust_evaluation import _policy
from integration.plugin_trust.runtime import FakeSigner, FakeVerifier, caller_transaction
from integration.plugin_trust.test_trust_registry import AT, _revocation, _seed
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from ars.contracts.canonicalization import canonical_bytes
from ars.plugin_runtime.trust import (
    EventStatus,
    MutationMetadata,
    RegistryIntegrityError,
    SequenceConflict,
    TrustConsumerRepository,
    TrustEventStore,
    TrustRegistry,
    TrustScope,
)
from ars.plugin_runtime.trust.contracts import digest_value


async def _superuser_execute(
    plugin_trust_postgres, statement: str, parameters: dict[str, Any] | None = None
) -> None:
    engine = create_async_engine(
        "postgresql+asyncpg://ars_admin:local-only-password"
        f"@127.0.0.1:{plugin_trust_postgres.port}/ars_persistence",
        poolclass=NullPool,
    )
    try:
        async with engine.begin() as connection:
            await connection.execute(text("SET LOCAL session_replication_role = replica"))
            await connection.execute(text(statement), parameters or {})
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_unknown_and_corrupt_replays_fail_closed(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        store = TrustEventStore(session)
        scope = TrustScope("SYSTEM", "SYSTEM")
        assert await store.replay(scope, owner_tenant_id="SYSTEM") == []
        with pytest.raises(RegistryIntegrityError):
            await store.replay(scope, owner_tenant_id="SYSTEM", after_seq=1)

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    await _superuser_execute(
        plugin_trust_postgres,
        "DELETE FROM plugin_trust.events WHERE trust_seq = 2",
    )
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        with pytest.raises(SequenceConflict):
            await TrustEventStore(session).replay(
                TrustScope("SYSTEM", "SYSTEM"),
                owner_tenant_id="SYSTEM",
                limit=3,
            )

    await _superuser_execute(
        plugin_trust_postgres,
        "DELETE FROM plugin_trust.events WHERE trust_seq = 3",
    )
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        with pytest.raises(SequenceConflict):
            await TrustEventStore(session).replay(
                TrustScope("SYSTEM", "SYSTEM"),
                owner_tenant_id="SYSTEM",
                after_seq=1,
            )


@pytest.mark.asyncio
async def test_replay_rejects_nonempty_page_that_short_reads_stored_tail(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        await registry.revoke(_revocation(4))

    await _superuser_execute(
        plugin_trust_postgres,
        "DELETE FROM plugin_trust.events WHERE trust_seq = 4",
    )
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        with pytest.raises(SequenceConflict):
            await TrustEventStore(session).replay(
                TrustScope("SYSTEM", "SYSTEM"),
                owner_tenant_id="SYSTEM",
                after_seq=2,
            )


@pytest.mark.asyncio
@pytest.mark.parametrize("tamper", ["hash", "jcs", "row_identity", "invalid_contract"])
async def test_replay_rejects_persisted_payload_integrity_mismatch(
    plugin_trust_postgres, tamper: str
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))
        row = (
            await session.execute(
                text(
                    "SELECT payload_source, payload_jcs, payload_hash "
                    "FROM plugin_trust.events WHERE trust_seq = 3"
                )
            )
        ).one()

    event = json.loads(row[0])
    parameters: dict[str, Any] | None = None
    if tamper == "hash":
        parameters = {"payload_hash": "sha256:" + "f" * 64}
        statement = (
            "UPDATE plugin_trust.events SET payload_hash = :payload_hash WHERE trust_seq = 3"
        )
    elif tamper == "jcs":
        parameters = {"payload_jcs": b'{"tampered":true}'}
        statement = "UPDATE plugin_trust.events SET payload_jcs = :payload_jcs WHERE trust_seq = 3"
    elif tamper == "row_identity":
        event["trust_seq"] = 4
        parameters = {
            "payload_source": canonical_bytes(event).decode("utf-8"),
            "payload_jcs": canonical_bytes(event),
            "payload_hash": digest_value(event),
        }
        statement = (
            "UPDATE plugin_trust.events SET payload_source = :payload_source, "
            "payload_jcs = :payload_jcs, payload_hash = :payload_hash "
            "WHERE trust_seq = 3"
        )
    else:
        parameters = {
            "payload_source": "not-json",
            "payload_jcs": b"not-json",
            "payload_hash": digest_value("not-json"),
        }
        statement = (
            "UPDATE plugin_trust.events SET payload_source = :payload_source, "
            "payload_jcs = :payload_jcs, payload_hash = :payload_hash "
            "WHERE trust_seq = 3"
        )
    await _superuser_execute(plugin_trust_postgres, statement, parameters)

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        with pytest.raises(RegistryIntegrityError):
            await TrustEventStore(session).replay(
                TrustScope("SYSTEM", "SYSTEM"),
                owner_tenant_id="SYSTEM",
                after_seq=2,
            )


@pytest.mark.asyncio
async def test_consumer_missing_inbox_and_tenant_context_fail_closed(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        events = await TrustEventStore(session).replay(
            TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", limit=3
        )
        consumer = TrustConsumerRepository(session, "missing-inbox")
        await TrustEventStore(session)._set_context(TrustScope("TENANT", "tenant-a"), "tenant-a")
        caller = (
            await session.execute(text("SELECT current_setting('app.caller_id', true)"))
        ).scalar_one()
        assert caller == "*"
        await TrustEventStore(session)._set_context(TrustScope("SYSTEM", "SYSTEM"), "SYSTEM")
        await session.execute(
            text(
                """
                INSERT INTO plugin_trust.consumer_cursors (
                  consumer_name, scope_type, scope_id, owner_tenant_id, last_applied_seq
                ) VALUES ('missing-inbox', 'SYSTEM', 'SYSTEM', 'SYSTEM', 2)
                """
            )
        )
        result = await consumer.deliver(events[0], owner_tenant_id="SYSTEM")
        assert result.status is EventStatus.INTEGRITY_CONFLICT
        assert result.reason == "inbox_evidence_missing"


@pytest.mark.asyncio
async def test_consumer_rejects_invalid_event_without_sensitive_detail(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        consumer = TrustConsumerRepository(session, "valid")
        result = await consumer.deliver({"secret": "do-not-reflect"}, owner_tenant_id="SYSTEM")
        assert result.status is EventStatus.INVALID
        assert "secret" not in result.reason


@pytest.mark.asyncio
async def test_persistent_consumer_separates_same_caller_id_in_two_tenants(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    for tenant_id in ("tenant-a", "tenant-b"):
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, "shared-caller"
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            policy = {
                **_policy("CALLER", "shared-caller"),
                "policy_id": f"policy-{tenant_id}",
                "trust_seq": 1,
                "signer_anchor_id": "key-a",
                "allowed_anchor_ids": ["key-a"],
            }
            await registry.register_policy(
                policy,
                MutationMetadata(f"request-{tenant_id}", f"admin-{tenant_id}", AT, tenant_id),
            )
            events = await TrustEventStore(session).replay(
                TrustScope("CALLER", "shared-caller"), owner_tenant_id=tenant_id
            )
            assert len(events) == 1
            result = await TrustConsumerRepository(session, "tenant-isolation").deliver(
                events[0], owner_tenant_id=tenant_id
            )
            assert result.status is EventStatus.APPLIED


class ZeroRowResult:
    rowcount = 0


class ApplySession:
    def __init__(self) -> None:
        self.calls = 0

    async def execute(self, statement, parameters):
        del statement, parameters
        self.calls += 1
        if self.calls == 1:
            return object()
        return ZeroRowResult()


@pytest.mark.asyncio
async def test_consumer_cursor_cas_failure_raises_integrity_error() -> None:
    consumer = TrustConsumerRepository(cast(AsyncSession, ApplySession()), "cas")
    parameters = {
        "consumer_name": "cas",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "owner_tenant_id": "SYSTEM",
        "event_id": "event",
        "trust_seq": 1,
        "payload_hash": "sha256:" + "a" * 64,
    }
    with pytest.raises(RegistryIntegrityError):
        await consumer._apply(parameters, 1)


def test_empty_consumer_name_is_rejected() -> None:
    with pytest.raises(ValueError):
        TrustConsumerRepository(cast(AsyncSession, ApplySession()), "")
