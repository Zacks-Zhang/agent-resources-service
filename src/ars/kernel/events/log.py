from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes

from ._rows import EVENT_COLUMNS, event_from_row, json_text
from .errors import ReplayIntegrityError, ResyncRequiredError
from .models import Aggregate, EventDraft, StoredEvent

MAX_REPLAY_LIMIT = 1000


def stream_parameters(aggregate: Aggregate) -> dict[str, Any]:
    return {
        "domain": aggregate.domain,
        "tenant_id": aggregate.tenant_id,
        "caller_id": aggregate.caller_id,
        "aggregate_id": aggregate.aggregate_id,
    }


def check_replay_contiguity(events: list[StoredEvent], after_seq: int) -> None:
    expected = after_seq + 1
    for index, event in enumerate(events):
        if event.aggregate_seq != expected:
            error = ResyncRequiredError if index == 0 else ReplayIntegrityError
            raise error(f"expected aggregate_seq={expected}, got {event.aggregate_seq}")
        expected += 1


def check_empty_replay(head: int | None, after_seq: int) -> None:
    if head is None and after_seq > 0:
        raise ReplayIntegrityError("cannot replay a nonempty suffix of an unknown aggregate")
    if head is not None and head != after_seq:
        error = ResyncRequiredError if head > after_seq else ReplayIntegrityError
        raise error(f"requested after_seq={after_seq}, retained head={head}")


class EventLogRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def append(self, draft: EventDraft) -> StoredEvent:
        parameters = stream_parameters(draft.aggregate)
        parameters["business_state"] = json_text(draft.business_state)
        await self.session.execute(
            text(
                """
                INSERT INTO kernel_events.aggregate_heads (
                    domain, tenant_id, caller_id, aggregate_id, business_state
                ) VALUES (
                    :domain, :tenant_id, :caller_id, :aggregate_id,
                    CAST(:business_state AS jsonb)
                ) ON CONFLICT DO NOTHING
                """
            ),
            parameters,
        )
        result = await self.session.execute(
            text(
                """
                UPDATE kernel_events.aggregate_heads
                SET last_event_seq = last_event_seq + 1,
                    business_state = CAST(:business_state AS jsonb)
                WHERE domain = :domain AND tenant_id = :tenant_id
                  AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                RETURNING last_event_seq
                """
            ),
            parameters,
        )
        sequence = result.scalar_one()
        event = StoredEvent(
            aggregate=draft.aggregate,
            aggregate_seq=sequence,
            event_id=draft.event_id,
            event_type=draft.event_type,
            occurred_at=draft.occurred_at,
            schema_version=draft.schema_version,
            trace_id=draft.trace_id,
            payload=draft.payload,
            payload_hash=draft.payload_hash or "",
        )
        payload_text = json_text(event.payload)
        parameters.update(
            {
                "aggregate_seq": sequence,
                "event_id": event.event_id,
                "event_type": event.event_type,
                "occurred_at": event.occurred_at,
                "schema_version": event.schema_version,
                "trace_id": event.trace_id,
                "payload_source": payload_text,
                "payload_jcs": canonical_bytes(event.payload),
                "payload_hash": event.payload_hash,
            }
        )
        await self.session.execute(
            text(
                """
                INSERT INTO kernel_events.domain_events (
                    domain, tenant_id, caller_id, aggregate_id, aggregate_seq,
                    event_id, event_type, occurred_at, schema_version, trace_id,
                    payload_source, payload_jcs, payload_hash
                ) VALUES (
                    :domain, :tenant_id, :caller_id, :aggregate_id, :aggregate_seq,
                    :event_id, :event_type, :occurred_at, :schema_version, :trace_id,
                    :payload_source, :payload_jcs, :payload_hash
                )
                """
            ),
            parameters,
        )
        await self.session.execute(
            text(
                """
                INSERT INTO kernel_events.outbox_publications (
                    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
                ) VALUES (
                    :domain, :tenant_id, :caller_id, :aggregate_id, :aggregate_seq, :event_id
                )
                """
            ),
            parameters,
        )
        return event

    async def replay(
        self, aggregate: Aggregate, after_seq: int = 0, limit: int = 100
    ) -> list[StoredEvent]:
        if isinstance(after_seq, bool) or after_seq < 0:
            raise ValueError("after_seq must be non-negative")
        if isinstance(limit, bool) or not 1 <= limit <= MAX_REPLAY_LIMIT:
            raise ValueError("limit must be between 1 and 1000")
        result = await self.session.execute(
            text(
                f"""
                WITH replay_batch AS MATERIALIZED (
                    SELECT {EVENT_COLUMNS} FROM kernel_events.domain_events
                    WHERE domain = :domain AND tenant_id = :tenant_id
                      AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                      AND aggregate_seq > :after_seq
                    ORDER BY aggregate_seq LIMIT :limit
                ), head_snapshot AS MATERIALIZED (
                    SELECT last_event_seq FROM kernel_events.aggregate_heads
                    WHERE domain = :domain AND tenant_id = :tenant_id
                      AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                )
                SELECT replay_batch.*,
                    head_snapshot.last_event_seq AS _head_last_event_seq
                FROM replay_batch
                FULL OUTER JOIN head_snapshot ON TRUE
                ORDER BY replay_batch.aggregate_seq
                """
            ),
            stream_parameters(aggregate) | {"after_seq": after_seq, "limit": limit},
        )
        rows = list(result.mappings())
        events = [event_from_row(row) for row in rows if row["aggregate_seq"] is not None]
        check_replay_contiguity(events, after_seq)
        if not events:
            head = rows[0]["_head_last_event_seq"] if rows else None
            check_empty_replay(head, after_seq)
        return events

    @staticmethod
    def _check_replay(events: list[StoredEvent], after_seq: int) -> None:
        check_replay_contiguity(events, after_seq)

    @staticmethod
    def _check_empty_replay(head: int | None, after_seq: int) -> None:
        check_empty_replay(head, after_seq)

    async def head(self, aggregate: Aggregate) -> tuple[int, dict[str, Any]] | None:
        result = await self.session.execute(
            text(
                """
                SELECT last_event_seq, business_state FROM kernel_events.aggregate_heads
                WHERE domain = :domain AND tenant_id = :tenant_id
                  AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                """
            ),
            stream_parameters(aggregate),
        )
        row = result.mappings().one_or_none()
        if row is None:
            return None
        state = row["business_state"]
        if isinstance(state, str):
            state = json.loads(state)
        return row["last_event_seq"], state
