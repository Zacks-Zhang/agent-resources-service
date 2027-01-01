"""能力视图发布事件中继与事件日志 replay（复用 kernel.events 语义）。"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.domain.scope import CallerScope
from ars.kernel.events.consumer import ConsumerRepository, ConsumerTables, Projection
from ars.kernel.events.errors import StalePublisherError
from ars.kernel.events.log import (
    MAX_REPLAY_LIMIT,
    check_empty_replay,
    check_replay_contiguity,
    stream_parameters,
)
from ars.kernel.events.models import (
    Aggregate,
    DeliveryResult,
    Publication,
    StoredEvent,
    identifier,
)
from ars.kernel.events.outbox import MAX_LEASE_SECONDS

from ._session import bool_value, caller_transaction, datetime_value, int_value, text_value

EVENT_COLUMNS = """
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id,
    event_type, occurred_at, schema_version, trace_id, payload_json, payload_hash
"""


def _aggregate(scope: CallerScope) -> Aggregate:
    return Aggregate("mcp", scope.tenant_id, scope.caller_id, scope.workspace_id)


def _event_from_row(row: Mapping[str, Any]) -> StoredEvent:
    """SQLAlchemy asyncpg 将 jsonb 解码为对象；对象形状与 payload_hash 由 StoredEvent 校验。"""

    return StoredEvent(
        aggregate=Aggregate(
            domain="mcp",
            tenant_id=text_value(row, "tenant_id"),
            caller_id=text_value(row, "caller_id"),
            aggregate_id=text_value(row, "aggregate_id"),
        ),
        aggregate_seq=int_value(row, "aggregate_seq"),
        event_id=text_value(row, "event_id"),
        event_type=text_value(row, "event_type"),
        occurred_at=datetime_value(row, "occurred_at"),
        schema_version=text_value(row, "schema_version"),
        trace_id=text_value(row, "trace_id"),
        payload=row["payload_json"],
        payload_hash=text_value(row, "payload_hash"),
    )


class CapabilityViewEventRelay:
    """发布事件中继：有界 lease 抢占、过期回收与 owner/epoch fencing。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def claim(
        self, scope: CallerScope, *, owner: str, lease_seconds: int = 30
    ) -> Publication | None:
        identifier(owner, "owner")
        if isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
            raise ValueError(f"lease_seconds must be between 1 and {MAX_LEASE_SECONDS}")
        parameters = stream_parameters(_aggregate(scope))
        async with caller_transaction(self._factory, scope) as session:
            row = (
                (
                    await session.execute(
                        text(
                            """
                        SELECT event_id, aggregate_seq,
                               (lease_expires_at IS NULL OR lease_expires_at <= now())
                                   AS reclaimable
                        FROM mcp.capability_view_events
                        WHERE domain = :domain AND tenant_id = :tenant_id
                          AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                          AND published_at IS NULL
                        ORDER BY aggregate_seq
                        LIMIT 1 FOR UPDATE
                        """
                        ),
                        parameters,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if row is None or not bool_value(row, "reclaimable"):
                return None
            event_id = text_value(row, "event_id")
            aggregate_seq = int_value(row, "aggregate_seq")
            lease = (
                (
                    await session.execute(
                        text(
                            """
                        UPDATE mcp.capability_view_events
                        SET lease_owner = :owner, lease_epoch = lease_epoch + 1,
                            lease_expires_at = now() + make_interval(secs => :seconds)
                        WHERE domain = :domain AND tenant_id = :tenant_id
                          AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                          AND event_id = :event_id AND published_at IS NULL
                        RETURNING lease_epoch, lease_expires_at
                        """
                        ),
                        parameters
                        | {"event_id": event_id, "owner": owner, "seconds": lease_seconds},
                    )
                )
                .mappings()
                .one()
            )
            stored = (
                (
                    await session.execute(
                        text(
                            f"""
                        SELECT {EVENT_COLUMNS} FROM mcp.capability_view_events
                        WHERE domain = :domain AND tenant_id = :tenant_id
                          AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                          AND aggregate_seq = :aggregate_seq
                        """
                        ),
                        parameters | {"aggregate_seq": aggregate_seq},
                    )
                )
                .mappings()
                .one()
            )
        return Publication(
            event=_event_from_row(stored),
            owner=owner,
            epoch=int_value(lease, "lease_epoch"),
            expires_at=datetime_value(lease, "lease_expires_at"),
        )

    async def mark_published(self, publication: Publication) -> None:
        event = publication.event
        scope = CallerScope(
            tenant_id=event.aggregate.tenant_id,
            caller_id=event.aggregate.caller_id,
            workspace_id=event.aggregate.aggregate_id,
        )
        parameters = stream_parameters(event.aggregate) | {
            "event_id": event.event_id,
            "owner": publication.owner,
            "epoch": publication.epoch,
        }
        async with caller_transaction(self._factory, scope) as session:
            result = await session.execute(
                text(
                    """
                    UPDATE mcp.capability_view_events
                    SET published_at = COALESCE(published_at, now())
                    WHERE domain = :domain AND tenant_id = :tenant_id
                      AND caller_id = :caller_id AND event_id = :event_id
                      AND lease_owner = :owner AND lease_epoch = :epoch
                    """
                ),
                parameters,
            )
            if cast(CursorResult[Any], result).rowcount != 1:
                raise StalePublisherError("publication lease is stale")


class CapabilityViewEventLog:
    """发布事件日志：按连续 aggregate_seq 重放并校验 payload hash。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def replay(
        self, scope: CallerScope, *, after_seq: int = 0, limit: int = 100
    ) -> tuple[StoredEvent, ...]:
        if isinstance(after_seq, bool) or after_seq < 0:
            raise ValueError("after_seq must be non-negative")
        if isinstance(limit, bool) or not 1 <= limit <= MAX_REPLAY_LIMIT:
            raise ValueError(f"limit must be between 1 and {MAX_REPLAY_LIMIT}")
        parameters = stream_parameters(_aggregate(scope)) | {
            "after_seq": after_seq,
            "limit": limit,
        }
        async with caller_transaction(self._factory, scope) as session:
            result = await session.execute(
                text(
                    f"""
                    WITH replay_batch AS MATERIALIZED (
                        SELECT {EVENT_COLUMNS} FROM mcp.capability_view_events
                        WHERE domain = :domain AND tenant_id = :tenant_id
                          AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                          AND aggregate_seq > :after_seq
                        ORDER BY aggregate_seq LIMIT :limit
                    ), head_snapshot AS MATERIALIZED (
                        SELECT MAX(aggregate_seq) AS last_event_seq
                        FROM mcp.capability_view_events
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
                parameters,
            )
            rows = list(result.mappings())
        events = [_event_from_row(row) for row in rows if row["aggregate_seq"] is not None]
        check_replay_contiguity(events, after_seq)
        if not events:
            head = rows[0]["_head_last_event_seq"] if rows else None
            check_empty_replay(head, after_seq)
        return tuple(events)


CAPABILITY_VIEW_CONSUMER_TABLES = ConsumerTables(
    "mcp.capability_view_event_cursors",
    "mcp.capability_view_event_inbox",
    "mcp.capability_view_event_gaps",
    "mcp.capability_view_event_conflicts",
)


class CapabilityViewEventConsumer:
    """发布事件消费者：单调应用、持久游标、缺口与冲突复用 kernel 语义。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession], consumer_name: str) -> None:
        self._factory = factory
        self.consumer_name = consumer_name

    async def deliver(
        self, scope: CallerScope, event: StoredEvent, apply: Projection
    ) -> DeliveryResult:
        self._check_scope(scope, event)
        async with caller_transaction(self._factory, scope) as session:
            return await self._repository(session).deliver(event, apply)

    async def recover(
        self, scope: CallerScope, events: Iterable[StoredEvent], apply: Projection
    ) -> list[DeliveryResult]:
        items = tuple(events)
        for event in items:
            self._check_scope(scope, event)
        async with caller_transaction(self._factory, scope) as session:
            return await self._repository(session).recover(items, apply)

    async def cursor_seq(self, scope: CallerScope) -> int | None:
        async with caller_transaction(self._factory, scope) as session:
            return await self._repository(session).cursor_seq(_aggregate(scope))

    async def pending_gap(self, scope: CallerScope) -> int | None:
        async with caller_transaction(self._factory, scope) as session:
            return await self._repository(session).pending_gap(_aggregate(scope))

    def _repository(self, session: AsyncSession) -> ConsumerRepository:
        return ConsumerRepository(
            session, self.consumer_name, tables=CAPABILITY_VIEW_CONSUMER_TABLES
        )

    @staticmethod
    def _check_scope(scope: CallerScope, event: StoredEvent) -> None:
        if event.aggregate != _aggregate(scope):
            raise ValueError("event aggregate does not match the caller scope")
