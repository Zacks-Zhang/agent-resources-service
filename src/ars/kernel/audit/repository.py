from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditRecord

MAX_AUDIT_LIMIT = 1000

FIELDS = (
    "audit_id",
    "occurred_at",
    "tenant_id",
    "caller_id",
    "principal_id",
    "domain",
    "action",
    "outcome",
    "request_id",
    "trace_id",
    "request_hash",
    "resource_ref",
    "reason_code",
    "evidence_hash",
    "actor_ref",
    "user_ref",
    "client_id",
    "agent_id",
    "session_id",
    "task_id",
    "task_revision",
    "fencing_epoch",
    "event_id",
    "event_domain",
    "event_aggregate_id",
    "event_aggregate_seq",
    "provider_revision",
    "plugin_revision",
    "manifest_revision",
    "policy_revision",
    "source_revision",
)
COLUMNS = ", ".join(FIELDS)
VALUES = ", ".join(f":{field}" for field in FIELDS)


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def append(self, record: AuditRecord) -> None:
        if not isinstance(record, AuditRecord):
            raise TypeError("record must be an AuditRecord")
        parameters = {field: getattr(record, field) for field in FIELDS}
        await self.session.execute(
            text(f"INSERT INTO kernel_audit.audit_records ({COLUMNS}) VALUES ({VALUES})"),
            parameters,
        )

    async def for_task(
        self, tenant_id: str, caller_id: str, task_id: str, limit: int = 100
    ) -> list[AuditRecord]:
        self._check_limit(limit)
        result = await self.session.execute(
            text(
                f"""
                SELECT {COLUMNS} FROM kernel_audit.audit_records
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND task_id = :task_id
                ORDER BY occurred_at, audit_id LIMIT :limit
                """
            ),
            {"tenant_id": tenant_id, "caller_id": caller_id, "task_id": task_id, "limit": limit},
        )
        return [self._from_row(row) for row in result.mappings()]

    async def for_event(
        self, tenant_id: str, caller_id: str, event_id: str, limit: int = 100
    ) -> list[AuditRecord]:
        self._check_limit(limit)
        result = await self.session.execute(
            text(
                f"""
                SELECT {COLUMNS} FROM kernel_audit.audit_records
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND event_id = :event_id
                ORDER BY occurred_at, audit_id LIMIT :limit
                """
            ),
            {
                "tenant_id": tenant_id,
                "caller_id": caller_id,
                "event_id": event_id,
                "limit": limit,
            },
        )
        return [self._from_row(row) for row in result.mappings()]

    @staticmethod
    def _check_limit(limit: int) -> None:
        if isinstance(limit, bool) or not 1 <= limit <= MAX_AUDIT_LIMIT:
            raise ValueError("limit must be between 1 and 1000")

    @staticmethod
    def _from_row(row: Any) -> AuditRecord:
        return AuditRecord(**{field: row[field] for field in FIELDS})
