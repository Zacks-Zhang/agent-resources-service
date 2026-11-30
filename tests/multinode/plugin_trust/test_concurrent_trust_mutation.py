from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest
from integration.plugin_trust.runtime import FakeSigner, FakeVerifier, caller_transaction
from integration.plugin_trust.test_trust_registry import _revocation, _seed
from sqlalchemy import text

from ars.plugin_runtime.trust import SequenceConflict, TrustRegistry, TrustScope

AT = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)


async def _seed_database(plugin_trust_postgres: Any) -> int:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        return await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))


async def _propose(
    plugin_trust_postgres: Any,
    sequence: int,
    suffix: str,
) -> str | Exception:
    retention: list[Any] = []
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        retention.append(registry)
        value = _revocation(sequence)
        value.update(
            revocation_id=f"revocation-{suffix}",
            request_id=f"request-{suffix}",
            evidence_ref=f"audit:{suffix}",
        )
        try:
            result = await registry.revoke(value)
            return "committed:" + str(result.trust_seq)
        except Exception as error:
            return error


@pytest.mark.asyncio
async def test_two_independent_sessions_linearize_one_sequence(plugin_trust_postgres) -> None:
    sequence = await _seed_database(plugin_trust_postgres)
    results = await asyncio.gather(
        _propose(plugin_trust_postgres, sequence, "node-a"),
        _propose(plugin_trust_postgres, sequence, "node-b"),
    )

    assert results.count(f"committed:{sequence}") == 1
    errors = [item for item in results if isinstance(item, Exception)]
    assert len(errors) == 1
    assert isinstance(errors[0], SequenceConflict)

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        counts = (
            await session.execute(
                text("""
            SELECT
              (SELECT count(*) FROM plugin_trust.events WHERE trust_seq = :sequence),
              (SELECT count(*) FROM plugin_trust.revocations WHERE trust_seq = :sequence),
              (SELECT count(*) FROM plugin_trust.audit_records WHERE trust_seq = :sequence),
              (SELECT count(*) FROM plugin_trust.outbox WHERE trust_seq = :sequence),
              (SELECT trust_seq FROM plugin_trust.scope_heads
               WHERE scope_type = 'SYSTEM' AND scope_id = 'SYSTEM')
        """),
                {"sequence": sequence},
            )
        ).one()
        assert counts == (1, 1, 1, 1, sequence)


@pytest.mark.asyncio
async def test_view_revision_advances_once_for_the_winner(plugin_trust_postgres) -> None:
    sequence = await _seed_database(plugin_trust_postgres)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        before = (
            await session.execute(
                text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton")
            )
        ).scalar_one()
    await asyncio.gather(
        _propose(plugin_trust_postgres, sequence, "node-c"),
        _propose(plugin_trust_postgres, sequence, "node-d"),
    )
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        after = (
            await session.execute(
                text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton")
            )
        ).scalar_one()
    assert after == before + 1
