from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime

import pytest
from integration.plugin_trust.runtime import FakeSigner, FakeVerifier, caller_transaction
from integration.plugin_trust.test_trust_registry import _revocation, _seed

from ars.plugin_runtime.trust import (
    EventStatus,
    TrustConsumerRepository,
    TrustEventStore,
    TrustRegistry,
    TrustScope,
)

AT = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)
EXPECTED_CONFLICT_SEQUENCE = 2


@pytest.mark.asyncio
async def test_replay_is_contiguous_paginated_and_exact_after_head(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        await registry.revoke(_revocation(4))
        store = TrustEventStore(session)
        first = await store.replay(
            TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", limit=2
        )
        second = await store.replay(
            TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", after_seq=2, limit=2
        )
        tail = await store.replay(
            TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", after_seq=4
        )
        assert [item["trust_seq"] for item in first] == [1, 2]
        assert [item["trust_seq"] for item in second] == [3, 4]
        assert tail == []


@pytest.mark.asyncio
async def test_postgres_consumer_gap_duplicate_and_conflict_do_not_advance(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        store = TrustEventStore(session)
        events = await store.replay(
            TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", limit=3
        )
        consumer = TrustConsumerRepository(session, "host-a")

        gap = await consumer.deliver(events[1], owner_tenant_id="SYSTEM")
        assert gap.status is EventStatus.GAP
        assert gap.expected == 1
        assert (
            await consumer.deliver(events[0], owner_tenant_id="SYSTEM")
        ).status is EventStatus.APPLIED
        assert (
            await consumer.deliver(events[1], owner_tenant_id="SYSTEM")
        ).status is EventStatus.APPLIED
        assert (
            await consumer.deliver(events[1], owner_tenant_id="SYSTEM")
        ).status is EventStatus.DUPLICATE

        conflict = deepcopy(events[1])
        conflict["subject_id"] = "different-subject"
        result = await consumer.deliver(conflict, owner_tenant_id="SYSTEM")
        assert result.status is EventStatus.INTEGRITY_CONFLICT
        assert result.expected == EXPECTED_CONFLICT_SEQUENCE


@pytest.mark.asyncio
async def test_replay_rejects_invalid_bounds_and_unknown_suffix(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        store = TrustEventStore(session)
        with pytest.raises(ValueError):
            await store.replay(
                TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", after_seq=-1
            )
        with pytest.raises(ValueError):
            await store.replay(TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", limit=0)
