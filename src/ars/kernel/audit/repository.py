from __future__ import annotations

from dataclasses import fields
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.kernel.events import StoredEvent
from ars.kernel.tasks import Task

from .models import AuditCorrelationError, AuditDigest, AuditEntry, AuditRecord

MAX_AUDIT_LIMIT = 1000

DIGEST_FIELDS = (
    "resource_digest",
    "actor_digest",
    "user_digest",
    "client_digest",
    "agent_digest",
    "session_digest",
)
ENTRY_FIELDS = tuple(field.name for field in fields(AuditEntry))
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
    "resource_digest",
    "reason_code",
    "evidence_hash",
    "actor_digest",
    "user_digest",
    "client_digest",
    "agent_digest",
    "session_digest",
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

    async def append(
        self,
        entry: AuditEntry,
        *,
        task: Task | None = None,
        event: StoredEvent | None = None,
    ) -> AuditRecord:
        if not isinstance(entry, AuditEntry) or isinstance(entry, AuditRecord):
            raise TypeError("entry must be an AuditEntry, not an AuditRecord")
        if task is not None and not isinstance(task, Task):
            raise TypeError("task must be a Task")
        if event is not None and not isinstance(event, StoredEvent):
            raise TypeError("event must be a StoredEvent")
        correlation: dict[str, object] = {}
        if task is not None:
            correlation.update(await self._verify_task(entry, task))
        if event is not None:
            correlation.update(await self._verify_event(entry, event))
        source_revision = None
        if task is not None:
            source_revision = task.revision
        if event is not None:
            source_revision = event.aggregate_seq
        values = {field: getattr(entry, field) for field in ENTRY_FIELDS}
        record = AuditRecord(
            **values,
            **correlation,
            source_revision=source_revision,
        )
        parameters = {
            field: (
                value.value
                if field in DIGEST_FIELDS and (value := getattr(record, field)) is not None
                else getattr(record, field)
            )
            for field in FIELDS
        }
        await self.session.execute(
            text(f"INSERT INTO kernel_audit.audit_records ({COLUMNS}) VALUES ({VALUES})"),
            parameters,
        )
        return record

    async def _verify_task(self, entry: AuditEntry, task: Task) -> dict[str, object]:
        if (
            task.tenant_id != entry.tenant_id
            or task.caller_id != entry.caller_id
            or task.domain != entry.domain
        ):
            raise AuditCorrelationError("task identity does not match audit scope")
        result = await self.session.execute(
            text(
                """
                SELECT revision, fencing_epoch, domain FROM kernel_tasks.tasks
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND task_id = :task_id
                """
            ),
            {"tenant_id": task.tenant_id, "caller_id": task.caller_id, "task_id": task.task_id},
        )
        row = result.mappings().one_or_none()
        if (
            row is None
            or row["revision"] != task.revision
            or row["fencing_epoch"] != task.fencing_epoch
            or row["domain"] != task.domain
        ):
            raise AuditCorrelationError("task facts are not current in this transaction")
        return {
            "task_id": str(task.task_id),
            "task_revision": task.revision,
            "fencing_epoch": task.fencing_epoch,
        }

    async def _verify_event(self, entry: AuditEntry, event: StoredEvent) -> dict[str, object]:
        aggregate = event.aggregate
        if (
            aggregate.tenant_id != entry.tenant_id
            or aggregate.caller_id != entry.caller_id
            or aggregate.domain != entry.domain
        ):
            raise AuditCorrelationError("event identity does not match audit scope")
        result = await self.session.execute(
            text(
                """
                SELECT domain, aggregate_id, aggregate_seq, payload_hash
                FROM kernel_events.domain_events
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND event_id = :event_id
                """
            ),
            {
                "tenant_id": aggregate.tenant_id,
                "caller_id": aggregate.caller_id,
                "event_id": event.event_id,
            },
        )
        row = result.mappings().one_or_none()
        if (
            row is None
            or row["domain"] != aggregate.domain
            or row["aggregate_id"] != aggregate.aggregate_id
            or row["aggregate_seq"] != event.aggregate_seq
            or row["payload_hash"] != event.payload_hash
        ):
            raise AuditCorrelationError("event facts are not current in this transaction")
        return {
            "event_id": event.event_id,
            "event_domain": aggregate.domain,
            "event_aggregate_id": aggregate.aggregate_id,
            "event_aggregate_seq": event.aggregate_seq,
        }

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
        values = {field: row[field] for field in FIELDS}
        for field in DIGEST_FIELDS:
            if values[field] is not None:
                values[field] = AuditDigest(values[field])
        return AuditRecord(**values)
