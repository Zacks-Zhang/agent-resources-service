from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from ._rows import inbox_matches
from .log import stream_parameters
from .models import Aggregate, DeliveryResult, DeliveryStatus, StoredEvent, identifier

Projection = Callable[[AsyncSession, StoredEvent], Awaitable[None]]

_TABLE_IDENTIFIER = re.compile(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*")


@dataclass(frozen=True, slots=True)
class ConsumerTables:
    cursors: str
    inbox: str
    gaps: str
    conflicts: str

    def __post_init__(self) -> None:
        for name in ("cursors", "inbox", "gaps", "conflicts"):
            value = getattr(self, name)
            if not isinstance(value, str) or _TABLE_IDENTIFIER.fullmatch(value) is None:
                raise ValueError(f"{name} must be a schema-qualified lowercase identifier")


KERNEL_CONSUMER_TABLES = ConsumerTables(
    "kernel_events.consumer_cursors",
    "kernel_events.consumer_inbox",
    "kernel_events.consumer_gaps",
    "kernel_events.consumer_conflicts",
)


def consumer_parameters(consumer: str, aggregate: Aggregate) -> dict[str, Any]:
    identifier(consumer, "consumer")
    return stream_parameters(aggregate) | {"consumer_name": consumer}


class ConsumerRepository:
    def __init__(
        self,
        session: AsyncSession,
        consumer: str,
        *,
        tables: ConsumerTables = KERNEL_CONSUMER_TABLES,
    ) -> None:
        self.session = session
        identifier(consumer, "consumer")
        self.consumer = consumer
        self.tables = tables

    async def deliver(self, event: StoredEvent, apply: Projection) -> DeliveryResult:
        """Apply one event; ``apply`` may only write the database in this transaction."""
        parameters = consumer_parameters(self.consumer, event.aggregate)
        last = await self._lock_cursor(parameters)
        if await self._has_conflict(parameters):
            return DeliveryResult(DeliveryStatus.INTEGRITY_CONFLICT, last)
        conflict = await self._inbox_conflict(parameters, event, last)
        if conflict is not None:
            await self._record_conflict(parameters, event, last + 1, conflict)
            return DeliveryResult(DeliveryStatus.INTEGRITY_CONFLICT, last)
        if event.aggregate_seq <= last:
            return DeliveryResult(DeliveryStatus.DUPLICATE, last)
        expected = last + 1
        if event.aggregate_seq > expected:
            await self._record_gap(parameters, event, expected)
            return DeliveryResult(DeliveryStatus.GAP, last)
        await apply(self.session, event)
        await self._record_applied(parameters, event, expected)
        return DeliveryResult(DeliveryStatus.APPLIED, expected)

    async def recover(
        self, events: Iterable[StoredEvent], apply: Projection
    ) -> list[DeliveryResult]:
        results = []
        for event in events:
            result = await self.deliver(event, apply)
            results.append(result)
            if result.status not in {DeliveryStatus.APPLIED, DeliveryStatus.DUPLICATE}:
                break
        return results

    async def cursor_seq(self, aggregate: Aggregate) -> int | None:
        result = await self.session.execute(
            text(
                f"""
                SELECT last_applied_seq FROM {self.tables.cursors}
                WHERE consumer_name = :consumer_name AND domain = :domain
                  AND tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id
                """
            ),
            consumer_parameters(self.consumer, aggregate),
        )
        return result.scalar_one_or_none()

    async def pending_gap(self, aggregate: Aggregate) -> int | None:
        result = await self.session.execute(
            text(
                f"""
                SELECT observed_seq FROM {self.tables.gaps}
                WHERE consumer_name = :consumer_name AND domain = :domain
                  AND tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id
                ORDER BY observed_seq LIMIT 1
                """
            ),
            consumer_parameters(self.consumer, aggregate),
        )
        return result.scalar_one_or_none()

    async def _lock_cursor(self, parameters: dict[str, Any]) -> int:
        await self.session.execute(
            text(
                f"""
                INSERT INTO {self.tables.cursors} (
                    consumer_name, domain, tenant_id, caller_id, aggregate_id
                ) VALUES (
                    :consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id
                ) ON CONFLICT DO NOTHING
                """
            ),
            parameters,
        )
        result = await self.session.execute(
            text(
                f"""
                SELECT last_applied_seq FROM {self.tables.cursors}
                WHERE consumer_name = :consumer_name AND domain = :domain
                  AND tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id FOR UPDATE
                """
            ),
            parameters,
        )
        return result.scalar_one()

    async def _has_conflict(self, parameters: dict[str, Any]) -> bool:
        result = await self.session.execute(
            text(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.tables.conflicts}
                    WHERE consumer_name = :consumer_name AND domain = :domain
                      AND tenant_id = :tenant_id AND caller_id = :caller_id
                      AND aggregate_id = :aggregate_id
                )
                """
            ),
            parameters,
        )
        return result.scalar_one()

    async def _inbox_conflict(
        self, parameters: dict[str, Any], event: StoredEvent, last: int
    ) -> str | None:
        result = await self.session.execute(
            text(
                f"""
                SELECT event_id, domain, aggregate_id, aggregate_seq, event_type,
                       occurred_at, schema_version, trace_id, payload_hash
                FROM {self.tables.inbox}
                WHERE consumer_name = :consumer_name AND tenant_id = :tenant_id
                  AND caller_id = :caller_id
                  AND (event_id = :event_id OR (
                      domain = :domain AND aggregate_id = :aggregate_id
                      AND aggregate_seq = :aggregate_seq
                  ))
                """
            ),
            parameters | {"event_id": event.event_id, "aggregate_seq": event.aggregate_seq},
        )
        rows = list(result.mappings())
        if any(not inbox_matches(row, event) for row in rows):
            return "event_identity_mismatch"
        if rows and event.aggregate_seq > last:
            return "inbox_sequence_ahead_of_cursor"
        if not rows and event.aggregate_seq <= last:
            return "inbox_evidence_missing"
        gap = await self.session.execute(
            text(
                f"""
                SELECT event_id, payload_hash FROM {self.tables.gaps}
                WHERE consumer_name = :consumer_name AND domain = :domain
                  AND tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id AND observed_seq = :aggregate_seq
                """
            ),
            parameters | {"event_id": event.event_id, "aggregate_seq": event.aggregate_seq},
        )
        pending = gap.mappings().one_or_none()
        if pending is not None and (
            pending["event_id"] != event.event_id or pending["payload_hash"] != event.payload_hash
        ):
            return "pending_gap_mismatch"
        return None

    async def _record_gap(
        self, parameters: dict[str, Any], event: StoredEvent, expected: int
    ) -> None:
        await self.session.execute(
            text(
                f"""
                INSERT INTO {self.tables.gaps} (
                    consumer_name, domain, tenant_id, caller_id, aggregate_id,
                    expected_seq, observed_seq, event_id, payload_hash
                ) VALUES (
                    :consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id,
                    :expected_seq, :observed_seq, :event_id, :payload_hash
                ) ON CONFLICT (
                    consumer_name, domain, tenant_id, caller_id, aggregate_id, observed_seq
                )
                DO UPDATE SET expected_seq = EXCLUDED.expected_seq,
                    observed_seq = EXCLUDED.observed_seq, event_id = EXCLUDED.event_id,
                    payload_hash = EXCLUDED.payload_hash, updated_at = now()
                """
            ),
            parameters
            | {
                "expected_seq": expected,
                "observed_seq": event.aggregate_seq,
                "event_id": event.event_id,
                "payload_hash": event.payload_hash,
            },
        )

    async def _record_conflict(
        self,
        parameters: dict[str, Any],
        event: StoredEvent,
        expected: int,
        reason: str,
    ) -> None:
        await self.session.execute(
            text(
                f"""
                INSERT INTO {self.tables.conflicts} (
                    consumer_name, domain, tenant_id, caller_id, aggregate_id,
                    expected_seq, observed_seq, event_id, payload_hash, reason_code
                ) VALUES (
                    :consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id,
                    :expected_seq, :observed_seq, :event_id, :payload_hash, :reason_code
                )
                """
            ),
            parameters
            | {
                "expected_seq": expected,
                "observed_seq": event.aggregate_seq,
                "event_id": event.event_id,
                "payload_hash": event.payload_hash,
                "reason_code": reason,
            },
        )

    async def _record_applied(
        self, parameters: dict[str, Any], event: StoredEvent, expected: int
    ) -> None:
        values = parameters | {
            "aggregate_seq": event.aggregate_seq,
            "event_id": event.event_id,
            "event_type": event.event_type,
            "occurred_at": event.occurred_at,
            "schema_version": event.schema_version,
            "trace_id": event.trace_id,
            "payload_hash": event.payload_hash,
        }
        await self.session.execute(
            text(
                f"""
                INSERT INTO {self.tables.inbox} (
                    consumer_name, domain, tenant_id, caller_id, aggregate_id,
                    aggregate_seq, event_id, event_type, occurred_at, schema_version,
                    trace_id, payload_hash
                ) VALUES (
                    :consumer_name, :domain, :tenant_id, :caller_id, :aggregate_id,
                    :aggregate_seq, :event_id, :event_type, :occurred_at, :schema_version,
                    :trace_id, :payload_hash
                )
                """
            ),
            values,
        )
        result = await self.session.execute(
            text(
                f"""
                UPDATE {self.tables.cursors} SET last_applied_seq = :expected
                WHERE consumer_name = :consumer_name AND domain = :domain
                  AND tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id AND last_applied_seq = :expected - 1
                """
            ),
            values | {"expected": expected},
        )
        if cast(CursorResult[Any], result).rowcount != 1:
            raise RuntimeError("locked consumer cursor changed unexpectedly")
        await self.session.execute(
            text(
                f"""
                DELETE FROM {self.tables.gaps}
                WHERE consumer_name = :consumer_name AND domain = :domain
                  AND tenant_id = :tenant_id AND caller_id = :caller_id
                  AND aggregate_id = :aggregate_id
                  AND observed_seq = :aggregate_seq
                """
            ),
            values,
        )
