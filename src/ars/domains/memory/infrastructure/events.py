"""记忆域 outbox：aggregate_seq 在调用方持有聚合行锁时按 COALESCE(MAX)+1 连续分配。"""

from __future__ import annotations

import json

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.domain.events import EventDraft

from ._session import int_value
from ._sql import INSERT_EVENT


class PostgresEventOutbox:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append(self, draft: EventDraft) -> int:
        row = (
            (
                await self._session.execute(
                    text(INSERT_EVENT),
                    {
                        "domain": draft.aggregate.domain,
                        "tenant_id": draft.aggregate.tenant_id,
                        "caller_id": draft.aggregate.caller_id,
                        "aggregate_id": draft.aggregate.aggregate_id,
                        "event_id": draft.event_id,
                        "event_type": draft.event_type,
                        "occurred_at": draft.occurred_at,
                        "schema_version": draft.schema_version,
                        "trace_id": draft.trace_id,
                        "payload_source": json.dumps(
                            draft.payload,
                            ensure_ascii=False,
                            separators=(",", ":"),
                            sort_keys=True,
                        ),
                        "payload_jcs": canonical_bytes(draft.payload),
                        "payload_hash": draft.payload_hash,
                    },
                )
            )
            .mappings()
            .one()
        )
        return int_value(row, "aggregate_seq")
