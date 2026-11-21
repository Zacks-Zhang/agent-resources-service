from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from integration.kernel.runtime import CallerScope, KernelPostgres
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.audit import AuditRecord
from ars.kernel.events import Aggregate, EventDraft, StoredEvent
from ars.kernel.tasks import CreateTask, Task

DIGEST = "a" * 64
OTHER_DIGEST = "b" * 64
HASH = f"sha256:{DIGEST}"
OTHER_HASH = f"sha256:{OTHER_DIGEST}"
PROJECTION_SCHEMA = "kernel_test"
PROJECTION_TABLE = "kernel_test.effects"


def task_command(scope: CallerScope, *, key: str = "create-resource") -> CreateTask:
    return CreateTask(
        tenant_id=scope.tenant_id,
        caller_id=scope.caller_id,
        credential_id="credential-test",
        authz_context_hash=DIGEST,
        owner_digest=DIGEST,
        domain="model",
        operation="invoke",
        idempotency_key=key,
        request_hash=DIGEST,
    )


def aggregate_for(scope: CallerScope, name: str = "aggregate-1") -> Aggregate:
    return Aggregate("model", scope.tenant_id, scope.caller_id, name)


def event_draft(
    aggregate: Aggregate, event_id: str, payload: dict[str, Any] | None = None
) -> EventDraft:
    body = payload or {"sequence_event": event_id}
    return EventDraft(
        aggregate=aggregate,
        event_id=event_id,
        event_type="resource.changed",
        occurred_at=datetime.now(UTC),
        schema_version="1.0.0",
        trace_id=uuid.uuid4().hex,
        payload=body,
        business_state={"last_event": event_id},
    )


def audit_for(
    scope: CallerScope,
    task: Task,
    event: StoredEvent,
    audit_id: str = "audit-1",
) -> AuditRecord:
    return AuditRecord(
        audit_id=audit_id,
        occurred_at=datetime.now(UTC),
        tenant_id=scope.tenant_id,
        caller_id=scope.caller_id,
        principal_id="principal-test",
        domain="model",
        action="task.create",
        outcome="succeeded",
        request_id="request-test",
        trace_id=event.trace_id,
        request_hash=HASH,
        resource_ref=f"task://{task.task_id}",
        reason_code="completed",
        evidence_hash=HASH,
        actor_ref="actor:test",
        user_ref="user:test",
        client_id="client-test",
        agent_id="agent-test",
        session_id="session-test",
        task_id=str(task.task_id),
        task_revision=task.revision,
        fencing_epoch=task.fencing_epoch,
        event_id=event.event_id,
        event_domain=event.aggregate.domain,
        event_aggregate_id=event.aggregate.aggregate_id,
        event_aggregate_seq=event.aggregate_seq,
        provider_revision=3,
        plugin_revision=4,
        manifest_revision=5,
        policy_revision=6,
        source_revision=event.aggregate_seq,
    )


async def ensure_projection(runtime: KernelPostgres) -> None:
    engine = create_async_engine(runtime.administrator_url, poolclass=NullPool)
    try:
        async with engine.begin() as connection:
            await connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {PROJECTION_SCHEMA}"))
            await connection.execute(
                text(
                    f"""
                    CREATE TABLE IF NOT EXISTS {PROJECTION_TABLE} (
                        consumer_name text NOT NULL,
                        domain text NOT NULL,
                        tenant_id text NOT NULL,
                        caller_id text NOT NULL,
                        aggregate_id text NOT NULL,
                        aggregate_seq bigint NOT NULL,
                        effect text NOT NULL,
                        PRIMARY KEY (
                            consumer_name, domain, tenant_id, caller_id,
                            aggregate_id, aggregate_seq
                        )
                    )
                    """
                )
            )
            await connection.execute(
                text(f"ALTER TABLE {PROJECTION_TABLE} ENABLE ROW LEVEL SECURITY")
            )
            await connection.execute(
                text(f"ALTER TABLE {PROJECTION_TABLE} FORCE ROW LEVEL SECURITY")
            )
            await connection.execute(
                text(f"DROP POLICY IF EXISTS caller_isolation ON {PROJECTION_TABLE}")
            )
            await connection.execute(
                text(
                    f"""
                    CREATE POLICY caller_isolation ON {PROJECTION_TABLE} USING (
                        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
                        AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
                    ) WITH CHECK (
                        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
                        AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
                    )
                    """
                )
            )
            await connection.execute(
                text(f"GRANT USAGE ON SCHEMA {PROJECTION_SCHEMA} TO kernel_app")
            )
            await connection.execute(
                text(f"GRANT SELECT, INSERT ON {PROJECTION_TABLE} TO kernel_app")
            )
    finally:
        await engine.dispose()


def projection_for(consumer: str):
    async def apply(session: AsyncSession, event: StoredEvent) -> None:
        await session.execute(
            text(
                f"""
                INSERT INTO {PROJECTION_TABLE} (
                    consumer_name, domain, tenant_id, caller_id,
                    aggregate_id, aggregate_seq, effect
                ) VALUES (
                    :consumer_name, :domain, :tenant_id, :caller_id,
                    :aggregate_id, :aggregate_seq, :effect
                )
                """
            ),
            {
                "consumer_name": consumer,
                "domain": event.aggregate.domain,
                "tenant_id": event.aggregate.tenant_id,
                "caller_id": event.aggregate.caller_id,
                "aggregate_id": event.aggregate.aggregate_id,
                "aggregate_seq": event.aggregate_seq,
                "effect": f"applied:{event.event_id}",
            },
        )

    return apply


async def projection_count(session: AsyncSession, consumer: str) -> int:
    result = await session.execute(
        text(f"SELECT count(*) FROM {PROJECTION_TABLE} WHERE consumer_name = :consumer"),
        {"consumer": consumer},
    )
    return int(result.scalar_one())
