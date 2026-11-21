from typing import cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from ars.kernel.audit.repository import AuditRepository
from ars.kernel.events import Aggregate, ConsumerRepository, EventLogRepository, OutboxRepository
from ars.kernel.events.consumer import consumer_parameters

AGGREGATE = Aggregate("skill", "tenant-1", "caller-a", "aggregate-1")


@pytest.mark.parametrize("after_seq", [-1, True])
@pytest.mark.asyncio
async def test_replay_rejects_invalid_after_seq(after_seq: int) -> None:
    repository = EventLogRepository(cast(AsyncSession, None))
    with pytest.raises(ValueError, match="after_seq"):
        await repository.replay(AGGREGATE, after_seq=after_seq)


@pytest.mark.parametrize("limit", [0, 1001, True])
@pytest.mark.asyncio
async def test_replay_rejects_invalid_limit(limit: int) -> None:
    repository = EventLogRepository(cast(AsyncSession, None))
    with pytest.raises(ValueError, match="limit"):
        await repository.replay(AGGREGATE, limit=limit)


@pytest.mark.parametrize("seconds", [0, 3601, True])
@pytest.mark.asyncio
async def test_outbox_rejects_invalid_lease(seconds: int) -> None:
    repository = OutboxRepository(cast(AsyncSession, None))
    with pytest.raises(ValueError, match="lease_seconds"):
        await repository.claim(AGGREGATE, "worker-a", seconds)


@pytest.mark.asyncio
async def test_outbox_rejects_unsafe_owner_before_database_work() -> None:
    repository = OutboxRepository(cast(AsyncSession, None))
    with pytest.raises(ValueError, match="owner"):
        await repository.claim(AGGREGATE, "bad owner")


def test_consumer_identity_is_validated() -> None:
    parameters = consumer_parameters("consumer-a", AGGREGATE)
    assert parameters["consumer_name"] == "consumer-a"
    assert parameters["aggregate_id"] == "aggregate-1"
    with pytest.raises(ValueError, match="consumer"):
        ConsumerRepository(cast(AsyncSession, None), "bad consumer")
    with pytest.raises(ValueError, match="consumer"):
        consumer_parameters("bad consumer", AGGREGATE)


@pytest.mark.parametrize("limit", [0, 1001, True])
def test_audit_limit_validation(limit: int) -> None:
    with pytest.raises(ValueError, match="limit"):
        AuditRepository._check_limit(limit)
    AuditRepository._check_limit(1000)
