from __future__ import annotations

from collections.abc import Iterator
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession
from unit.kernel.events.test_models import aggregate, draft, inbox_row, stored

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.events import (
    ConsumerRepository,
    DeliveryResult,
    DeliveryStatus,
    EventLogRepository,
    OutboxRepository,
    ReplayIntegrityError,
    ResyncRequiredError,
)
from ars.kernel.events.consumer import Projection, consumer_parameters
from ars.kernel.events.models import StoredEvent


class StubMappings:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self.rows)

    def one_or_none(self) -> dict[str, Any] | None:
        if len(self.rows) > 1:
            raise AssertionError("one_or_none received multiple rows")
        return self.rows[0] if self.rows else None


class StubResult:
    def __init__(
        self,
        *,
        rows: list[dict[str, Any]] | None = None,
        scalar: Any = None,
        rowcount: int = 1,
    ) -> None:
        self.rows = rows or []
        self.scalar = scalar
        self.rowcount = rowcount

    def mappings(self) -> StubMappings:
        return StubMappings(self.rows)

    def scalar_one_or_none(self) -> Any:
        return self.scalar

    def scalar_one(self) -> Any:
        return self.scalar


class ScriptedSession:
    def __init__(self, results: list[StubResult]) -> None:
        self.results = iter(results)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def execute(self, statement: Any, parameters: dict[str, Any]) -> StubResult:
        self.calls.append((str(statement), parameters))
        try:
            return next(self.results)
        except StopIteration as error:
            raise AssertionError("unexpected additional database call") from error


@pytest.mark.asyncio
async def test_append_writes_independent_canonical_bytes_and_digest() -> None:
    async_session, scripted = session(
        [StubResult(), StubResult(scalar=1), StubResult(), StubResult()]
    )

    event = await EventLogRepository(async_session).append(draft())

    event_write = scripted.calls[2]
    assert "payload_jcs" in event_write[0]
    assert event_write[1]["payload_jcs"] == canonical_bytes(event.payload)
    assert event_write[1]["payload_hash"] == event.payload_hash
    assert event_write[1]["payload"] == '{"value":1}'
    assert event_write[1]["payload_source"] == event_write[1]["payload"]


def session(results: list[StubResult]) -> tuple[AsyncSession, ScriptedSession]:
    scripted = ScriptedSession(results)
    return cast(AsyncSession, scripted), scripted


@pytest.mark.asyncio
async def test_recover_stops_at_gap_without_applying_later_events(monkeypatch) -> None:
    repository = ConsumerRepository(cast(AsyncSession, None), "consumer-a")
    seen: list[int] = []

    async def deliver(event: StoredEvent, apply: Projection) -> DeliveryResult:
        seen.append(event.aggregate_seq)
        return DeliveryResult(DeliveryStatus.GAP, 0)

    monkeypatch.setattr(repository, "deliver", deliver)
    projected: list[int] = []

    async def projection(_session: AsyncSession, event: StoredEvent) -> None:
        projected.append(event.aggregate_seq)

    results = await repository.recover([stored(2), stored(1)], projection)
    assert [result.status for result in results] == [DeliveryStatus.GAP]
    assert seen == [2]
    assert projected == []


@pytest.mark.asyncio
async def test_inbox_ahead_of_cursor_is_an_integrity_conflict() -> None:
    event = stored(1)
    async_session, scripted = session([StubResult(rows=[inbox_row(event)])])
    repository = ConsumerRepository(async_session, "consumer-a")
    parameters = consumer_parameters("consumer-a", event.aggregate)

    reason = await repository._inbox_conflict(parameters, event, last=0)
    assert reason == "inbox_sequence_ahead_of_cursor"
    assert len(scripted.calls) == 1


@pytest.mark.asyncio
async def test_duplicate_without_inbox_evidence_is_not_acknowledged() -> None:
    event = stored(1)
    async_session, scripted = session([StubResult(rows=[])])
    repository = ConsumerRepository(async_session, "consumer-a")
    parameters = consumer_parameters("consumer-a", event.aggregate)

    reason = await repository._inbox_conflict(parameters, event, last=1)
    assert reason == "inbox_evidence_missing"
    assert len(scripted.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "gap",
    [
        {"event_id": "different-event", "payload_hash": None},
        {"event_id": None, "payload_hash": "sha256:" + "0" * 64},
    ],
)
async def test_pending_gap_identity_mismatch_is_a_conflict(gap: dict[str, Any]) -> None:
    event = stored(2)
    gap_row = {
        "event_id": gap["event_id"] or event.event_id,
        "payload_hash": gap["payload_hash"] or event.payload_hash,
    }
    async_session, _ = session([StubResult(rows=[]), StubResult(rows=[gap_row])])
    repository = ConsumerRepository(async_session, "consumer-a")
    parameters = consumer_parameters("consumer-a", event.aggregate)

    reason = await repository._inbox_conflict(parameters, event, last=0)
    assert reason == "pending_gap_mismatch"


@pytest.mark.asyncio
async def test_matching_pending_gap_remains_a_recoverable_gap() -> None:
    event = stored(2)
    gap = {"event_id": event.event_id, "payload_hash": event.payload_hash}
    async_session, _ = session([StubResult(rows=[]), StubResult(rows=[gap])])
    repository = ConsumerRepository(async_session, "consumer-a")
    parameters = consumer_parameters("consumer-a", event.aggregate)

    assert await repository._inbox_conflict(parameters, event, last=0) is None


@pytest.mark.asyncio
async def test_cursor_cas_failure_is_not_silently_committed() -> None:
    event = stored(1)
    async_session, scripted = session([StubResult(), StubResult(rowcount=0)])
    repository = ConsumerRepository(async_session, "consumer-a")
    parameters = consumer_parameters("consumer-a", event.aggregate)

    with pytest.raises(RuntimeError, match="locked consumer cursor changed"):
        await repository._record_applied(parameters, event, expected=1)
    inbox_write, cursor_write = scripted.calls
    assert "consumer_inbox" in inbox_write[0]
    assert "UPDATE kernel_events.consumer_cursors" in cursor_write[0]


@pytest.mark.asyncio
async def test_replay_rejects_suffix_of_unknown_aggregate() -> None:
    async_session, _ = session([StubResult(scalar=None)])
    with pytest.raises(ReplayIntegrityError, match="unknown aggregate"):
        await EventLogRepository(async_session)._check_empty_replay(aggregate(), after_seq=1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("head", "after", "error"),
    [
        (3, 1, ResyncRequiredError),
        (1, 3, ReplayIntegrityError),
    ],
)
async def test_empty_replay_distinguishes_retention_loss_and_future_cursor(
    head: int, after: int, error: type[Exception]
) -> None:
    async_session, _ = session([StubResult(scalar=head)])
    with pytest.raises(error, match="retained head"):
        await EventLogRepository(async_session)._check_empty_replay(aggregate(), after_seq=after)


@pytest.mark.asyncio
async def test_empty_replay_at_retained_head_is_complete() -> None:
    async_session, _ = session([StubResult(scalar=3)])
    await EventLogRepository(async_session)._check_empty_replay(aggregate(), after_seq=3)


@pytest.mark.asyncio
async def test_head_decodes_json_text_from_driver() -> None:
    row = {"last_event_seq": 3, "business_state": '{"status":"ready"}'}
    async_session, _ = session([StubResult(rows=[row])])
    assert await EventLogRepository(async_session).head(aggregate()) == (
        3,
        {"status": "ready"},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("lease_seconds", [1, 3600])
async def test_outbox_without_unpublished_events_does_not_write(lease_seconds: int) -> None:
    async_session, scripted = session([StubResult(rows=[])])
    result = await OutboxRepository(async_session).claim(
        aggregate(), "publisher-a", lease_seconds=lease_seconds
    )
    assert result is None
    assert len(scripted.calls) == 1
    assert "SELECT event_id" in scripted.calls[0][0]
