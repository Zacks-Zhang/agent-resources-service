from __future__ import annotations

from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from ._rows import EVENT_COLUMNS, event_from_row
from .errors import StalePublisherError
from .log import stream_parameters
from .models import Aggregate, Publication, identifier

MAX_LEASE_SECONDS = 3600


class OutboxRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def claim(
        self, aggregate: Aggregate, owner: str, lease_seconds: int = 30
    ) -> Publication | None:
        identifier(owner, "owner")
        if isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
            raise ValueError("lease_seconds must be between 1 and 3600")
        parameters = stream_parameters(aggregate)
        result = await self.session.execute(
            text(
                """
                SELECT event_id,
                       (lease_expires_at IS NULL OR lease_expires_at <= now()) AS reclaimable
                FROM kernel_events.outbox_publications
                WHERE domain = :domain AND tenant_id = :tenant_id
                  AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                  AND published_at IS NULL
                ORDER BY aggregate_seq
                LIMIT 1 FOR UPDATE
                """
            ),
            parameters,
        )
        row = result.mappings().one_or_none()
        if row is None:
            return None
        if not row["reclaimable"]:
            return None
        parameters.update({"event_id": row["event_id"], "owner": owner, "seconds": lease_seconds})
        claimed = await self.session.execute(
            text(
                """
                UPDATE kernel_events.outbox_publications
                SET lease_owner = :owner, lease_epoch = lease_epoch + 1,
                    lease_expires_at = now() + make_interval(secs => :seconds)
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                  AND event_id = :event_id AND published_at IS NULL
                RETURNING lease_epoch, lease_expires_at
                """
            ),
            parameters,
        )
        lease = claimed.mappings().one()
        stored = await self.session.execute(
            text(
                f"""
                SELECT {EVENT_COLUMNS} FROM kernel_events.domain_events
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND event_id = :event_id
                """
            ),
            parameters,
        )
        return Publication(
            event=event_from_row(stored.mappings().one()),
            owner=owner,
            epoch=lease["lease_epoch"],
            expires_at=lease["lease_expires_at"],
        )

    async def mark_published(self, publication: Publication) -> None:
        event = publication.event
        result = await self.session.execute(
            text(
                """
                UPDATE kernel_events.outbox_publications
                SET published_at = COALESCE(published_at, now())
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                  AND event_id = :event_id AND lease_owner = :owner AND lease_epoch = :epoch
                """
            ),
            {
                "tenant_id": event.aggregate.tenant_id,
                "caller_id": event.aggregate.caller_id,
                "event_id": event.event_id,
                "owner": publication.owner,
                "epoch": publication.epoch,
            },
        )
        if cast(CursorResult[Any], result).rowcount != 1:
            raise StalePublisherError("publication lease is stale")
