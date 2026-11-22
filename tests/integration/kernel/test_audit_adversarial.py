from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from integration.kernel.kernel_steps import (
    aggregate_for,
    audit_for,
    event_draft,
    task_command,
)
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.audit import (
    AuditCorrelationError,
    AuditDigest,
    AuditRecord,
    AuditRepository,
)
from ars.kernel.audit.repository import COLUMNS, FIELDS
from ars.kernel.events import EventLogRepository
from ars.kernel.events.models import digest
from ars.kernel.tasks import TaskRepository

SECRET = "bearer:synthetic-secret-value"
DIGEST_FIELDS = (
    "resource_digest",
    "actor_digest",
    "user_digest",
    "client_digest",
    "agent_digest",
    "session_digest",
)


async def _facts(factory, scope):
    async with caller_transaction(factory, scope) as session:
        task = await TaskRepository(session).create(task_command(scope))
        event = await EventLogRepository(session).append(
            event_draft(aggregate_for(scope), "audit-adversarial-event")
        )
        return task, event


async def _insert_direct_variant(factory, scope, changes: dict[str, str]) -> None:
    selected = [changes.get(name, name) for name in FIELDS[1:]]
    audit_id = changes.get("audit_id", "audit_id || '-direct-forged'")
    statement = text(
        f"INSERT INTO kernel_audit.audit_records ({COLUMNS}) "
        f"SELECT {audit_id}, {', '.join(selected)} "
        "FROM kernel_audit.audit_records"
    )
    async with caller_transaction(factory, scope) as session:
        await session.execute(statement)


async def _insert_values(factory, scope, record: dict) -> None:
    columns = ", ".join(record)
    values = ", ".join(f":{name}" for name in record)
    async with caller_transaction(factory, scope) as session:
        await session.execute(
            text(f"INSERT INTO kernel_audit.audit_records ({columns}) VALUES ({values})"),
            record,
        )


async def _stored_audit(factory, scope) -> dict:
    async with caller_transaction(factory, scope) as session:
        result = await session.execute(text(f"SELECT {COLUMNS} FROM kernel_audit.audit_records"))
        return dict(result.mappings().one())


async def _insert_event(
    factory,
    scope,
    *,
    aggregate_id: str,
    event_id: str,
    sequence: int,
) -> None:
    async with caller_transaction(factory, scope) as session:
        head = await session.execute(
            text(
                "INSERT INTO kernel_events.aggregate_heads ("
                "domain, tenant_id, caller_id, aggregate_id, last_event_seq"
                ") VALUES ('model', :tenant, :caller, :aggregate, :sequence) "
                "ON CONFLICT (domain, tenant_id, caller_id, aggregate_id) "
                "DO UPDATE SET last_event_seq = EXCLUDED.last_event_seq "
                "WHERE aggregate_heads.last_event_seq = :previous"
            ),
            {
                "tenant": scope.tenant_id,
                "caller": scope.caller_id,
                "aggregate": aggregate_id,
                "sequence": sequence,
                "previous": sequence - 1,
            },
        )
        if getattr(head, "rowcount", 0) != 1:
            raise RuntimeError("negative-control aggregate head setup failed")
        await session.execute(
            text(
                "INSERT INTO kernel_events.domain_events ("
                "domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, "
                "event_type, occurred_at, schema_version, trace_id, payload, payload_source, "
                "payload_jcs, payload_hash"
                ") VALUES ('model', :tenant, :caller, :aggregate, :sequence, :event_id, "
                "'resource.changed', :occurred, '1.0.0', :trace, CAST('{}' AS jsonb), "
                ":payload_source, :payload_jcs, :payload_hash)"
            ),
            {
                "tenant": scope.tenant_id,
                "caller": scope.caller_id,
                "aggregate": aggregate_id,
                "sequence": sequence,
                "event_id": event_id,
                "occurred": datetime.now(UTC),
                "trace": uuid.uuid4().hex,
                "payload_source": "{}",
                "payload_jcs": canonical_bytes({}),
                "payload_hash": digest({}),
            },
        )


async def _seed_valid_linked_audit(factory, scope):
    task, event = await _facts(factory, scope)
    async with caller_transaction(factory, scope) as session:
        await AuditRepository(session).append(audit_for(scope, task, event), task=task, event=event)
    return task, event, await _stored_audit(factory, scope)


@pytest.mark.asyncio
@pytest.mark.parametrize("field", DIGEST_FIELDS)
async def test_reference_fields_never_store_raw_secret(
    session_factory, caller_scope, field: str
) -> None:
    task, event = await _facts(session_factory, caller_scope)
    base = audit_for(caller_scope, task, event)
    with pytest.raises(TypeError, match="AuditDigest"):
        replace(base, **{field: SECRET})
    expected = AuditDigest.from_text(SECRET)
    async with caller_transaction(session_factory, caller_scope) as session:
        record = await AuditRepository(session).append(
            replace(base, **{field: expected}), task=task, event=event
        )
        assert getattr(record, field) == expected

    async with caller_transaction(session_factory, caller_scope) as session:
        stored = await session.execute(
            text(
                f"SELECT {field}, row_to_json(audit_records)::text FROM kernel_audit.audit_records"
            )
        )
        column, serialized = stored.one()
        assert column == expected.value
        assert SECRET not in serialized
        raw_count = await session.execute(
            text(f"SELECT count(*) FROM kernel_audit.audit_records WHERE {field} = :secret"),
            {"secret": SECRET},
        )
        assert raw_count.scalar_one() == 0

    selected = [":secret" if name == field else name for name in FIELDS[1:]]
    statement = text(
        f"INSERT INTO kernel_audit.audit_records ({COLUMNS}) "
        f"SELECT audit_id || '-raw-secret', {', '.join(selected)} "
        "FROM kernel_audit.audit_records"
    )
    with pytest.raises(DBAPIError) as caught:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(statement, {"secret": SECRET})
    assert getattr(caught.value.orig, "sqlstate", None) == "23514"
    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        assert count.scalar_one() == 1


@pytest.mark.asyncio
async def test_legacy_reference_fields_and_records_are_not_append_inputs(
    session_factory, caller_scope
) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    with pytest.raises(TypeError):
        replace(entry, resource_ref=SECRET)
    record = AuditRecord(
        **{field.name: getattr(entry, field.name) for field in entry.__dataclass_fields__.values()}
    )
    with pytest.raises(TypeError, match="AuditEntry"):
        async with caller_transaction(session_factory, caller_scope) as session:
            await AuditRepository(session).append(record)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    (
        "nonexistent-task",
        "wrong-task-revision",
        "wrong-fencing-epoch",
        "nonexistent-event",
        "wrong-event-sequence",
    ),
)
async def test_false_audit_correlation_is_rejected(
    session_factory, caller_scope, case: str
) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    match case:
        case "nonexistent-task":
            task = replace(task, task_id=uuid.uuid4())
        case "wrong-task-revision":
            task = replace(task, revision=task.revision + 100)
        case "wrong-fencing-epoch":
            task = replace(task, fencing_epoch=task.fencing_epoch + 100)
        case "nonexistent-event":
            event = replace(event, event_id="nonexistent-event")
        case "wrong-event-sequence":
            event = replace(event, aggregate_seq=event.aggregate_seq + 100)
    with pytest.raises(AuditCorrelationError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await AuditRepository(session).append(entry, task=task, event=event)

    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        assert count.scalar_one() == 0


@pytest.mark.asyncio
async def test_source_revision_cannot_be_supplied_by_caller(session_factory, caller_scope) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    with pytest.raises(TypeError):
        replace(entry, source_revision=event.aggregate_seq + 100)
    async with caller_transaction(session_factory, caller_scope) as session:
        record = await AuditRepository(session).append(entry, task=task, event=event)
        assert record.source_revision == event.aggregate_seq
        count = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        assert count.scalar_one() == 1


@pytest.mark.asyncio
async def test_unlinked_audit_has_no_fabricated_correlation(session_factory, caller_scope) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    async with caller_transaction(session_factory, caller_scope) as session:
        record = await AuditRepository(session).append(entry)
        assert record.task_id is None
        assert record.task_revision is None
        assert record.fencing_epoch is None
        assert record.event_id is None
        assert record.event_aggregate_seq is None
        assert record.source_revision is None


@pytest.mark.asyncio
async def test_task_only_audit_derives_source_revision(session_factory, caller_scope) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    async with caller_transaction(session_factory, caller_scope) as session:
        record = await AuditRepository(session).append(entry, task=task)
        assert record.task_revision == task.revision
        assert record.source_revision == task.revision
        assert record.event_id is None


@pytest.mark.asyncio
async def test_event_only_audit_derives_source_revision(session_factory, caller_scope) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    async with caller_transaction(session_factory, caller_scope) as session:
        record = await AuditRepository(session).append(entry, event=event)
        assert record.task_id is None
        assert record.event_aggregate_seq == event.aggregate_seq
        assert record.source_revision == event.aggregate_seq


@pytest.mark.asyncio
@pytest.mark.parametrize("fact", ("task", "event"))
async def test_fact_scope_mismatch_is_rejected(session_factory, caller_scope, fact: str) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    if fact == "task":
        entry = replace(entry, caller_id="different-caller")
    else:
        entry = replace(entry, domain="skill")
    with pytest.raises(AuditCorrelationError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await AuditRepository(session).append(
                entry,
                task=task if fact == "task" else None,
                event=event if fact == "event" else None,
            )


@pytest.mark.asyncio
async def test_event_hash_mismatch_is_rejected(session_factory, caller_scope) -> None:
    task, event = await _facts(session_factory, caller_scope)
    entry = audit_for(caller_scope, task, event)
    changed = event_draft(event.aggregate, event.event_id, {"tampered": True})
    forged = replace(event, payload=changed.payload, payload_hash=changed.payload_hash)
    with pytest.raises(AuditCorrelationError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await AuditRepository(session).append(entry, event=forged)
    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        assert count.scalar_one() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    (
        {"task_id": "'nonexistent-task'"},
        {"task_revision": "task_revision + 100"},
        {"fencing_epoch": "fencing_epoch + 100"},
        {"event_id": "'nonexistent-event'"},
        {
            "event_aggregate_seq": "event_aggregate_seq + 100",
            "source_revision": "source_revision + 100",
        },
        {"source_revision": "source_revision + 100"},
    ),
    ids=(
        "nonexistent-task",
        "wrong-task-revision",
        "wrong-fencing-epoch",
        "nonexistent-event",
        "wrong-event-sequence",
        "wrong-source-revision",
    ),
)
async def test_direct_sql_cannot_forge_verified_correlation(
    session_factory, caller_scope, changes: dict[str, str]
) -> None:
    task, event = await _facts(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        await AuditRepository(session).append(
            audit_for(caller_scope, task, event), task=task, event=event
        )

    with pytest.raises(DBAPIError) as caught:
        await _insert_direct_variant(session_factory, caller_scope, changes)
    assert getattr(caught.value.orig, "sqlstate", None) == "A0002"

    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(
            text(
                "SELECT count(*) FROM kernel_audit.audit_records "
                "WHERE audit_id LIKE '%-direct-forged'"
            )
        )
        assert count.scalar_one() == 0


@pytest.mark.asyncio
async def test_direct_sql_cannot_add_source_to_unlinked_audit(
    session_factory, caller_scope
) -> None:
    task, event = await _facts(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        await AuditRepository(session).append(audit_for(caller_scope, task, event))
    with pytest.raises(DBAPIError) as caught:
        await _insert_direct_variant(session_factory, caller_scope, {"source_revision": "1"})
    assert getattr(caught.value.orig, "sqlstate", None) == "A0002"
    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(
            text(
                "SELECT count(*) FROM kernel_audit.audit_records "
                "WHERE audit_id LIKE '%-direct-forged'"
            )
        )
        assert count.scalar_one() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    (
        {"audit_id": "'bad/id'"},
        {"principal_id": "'bad/id'"},
        {"request_id": "''"},
        {"action": "'Bad Action'"},
        {"reason_code": "'Bad Reason'"},
    ),
    ids=("audit-id", "principal-id", "request-id", "action", "reason-code"),
)
async def test_direct_sql_enforces_controlled_audit_field_formats(
    session_factory, caller_scope, changes: dict[str, str]
) -> None:
    task, event = await _facts(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        await AuditRepository(session).append(
            audit_for(caller_scope, task, event), task=task, event=event
        )

    error = None
    try:
        await _insert_direct_variant(session_factory, caller_scope, changes)
    except DBAPIError as caught:
        error = caught
    if error is not None:
        assert getattr(error.orig, "sqlstate", None) == "23514"

    async with caller_transaction(session_factory, caller_scope) as session:
        count = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        records = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event.event_id
        )
        assert error is not None
        assert count.scalar_one() == 1
        assert len(records) == 1
        stored = records[0]
        assert stored.audit_id == "audit-1"
        assert stored.principal_id == "principal-test"
        assert stored.request_id == "request-test"
        assert stored.action == "task.create"
        assert stored.reason_code == "completed"


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ("tenant_id", "caller_id"))
async def test_scope_identifier_is_enforced_without_polluting_reads(
    session_factory, caller_scope, field: str
) -> None:
    _, event, valid = await _seed_valid_linked_audit(session_factory, caller_scope)
    invalid_scope = (
        CallerScope("bad/tenant", caller_scope.caller_id)
        if field == "tenant_id"
        else CallerScope(caller_scope.tenant_id, "bad/caller")
    )
    event_error = None
    try:
        await _insert_event(
            session_factory,
            invalid_scope,
            aggregate_id=event.aggregate.aggregate_id,
            event_id=event.event_id,
            sequence=event.aggregate_seq,
        )
    except DBAPIError as caught:
        event_error = caught
    invalid = valid | {
        "audit_id": "invalid-scope",
        "tenant_id": invalid_scope.tenant_id,
        "caller_id": invalid_scope.caller_id,
        "task_id": None,
        "task_revision": None,
        "fencing_epoch": None,
    }
    audit_error = None
    try:
        await _insert_values(session_factory, invalid_scope, invalid)
    except DBAPIError as caught:
        audit_error = caught

    async with caller_transaction(session_factory, invalid_scope) as session:
        event_count = await session.execute(
            text("SELECT count(*) FROM kernel_events.domain_events")
        )
        audit_count = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        audits = await AuditRepository(session).for_event(
            invalid_scope.tenant_id, invalid_scope.caller_id, event.event_id
        )
        assert event_error is not None
        assert audit_error is not None
        assert getattr(event_error.orig, "sqlstate", None) in {"23514", "22023"}
        assert getattr(audit_error.orig, "sqlstate", None) in {"23514", "A0002"}
        assert event_count.scalar_one() == 0
        assert audit_count.scalar_one() == 0
        assert audits == []

    async with caller_transaction(session_factory, caller_scope) as session:
        audits = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event.event_id
        )
        assert len(audits) == 1
        assert audits[0].tenant_id == caller_scope.tenant_id
        assert audits[0].caller_id == caller_scope.caller_id


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ("aggregate_id", "event_id"))
async def test_event_identifiers_cannot_pollute_audit_or_replay(
    session_factory, caller_scope, field: str
) -> None:
    _, event, valid = await _seed_valid_linked_audit(session_factory, caller_scope)
    aggregate_id = "bad/aggregate" if field == "aggregate_id" else event.aggregate.aggregate_id
    event_id = "event-legal" if field == "aggregate_id" else "bad/event"
    sequence = event.aggregate_seq + (1 if field == "event_id" else 0)
    event_error = None
    try:
        await _insert_event(
            session_factory,
            caller_scope,
            aggregate_id=aggregate_id,
            event_id=event_id,
            sequence=sequence,
        )
    except DBAPIError as caught:
        event_error = caught
    invalid = valid | {
        "audit_id": f"invalid-{field}",
        "event_id": event_id,
        "event_aggregate_id": aggregate_id,
        "event_aggregate_seq": sequence,
        "source_revision": sequence,
    }
    audit_error = None
    try:
        await _insert_values(session_factory, caller_scope, invalid)
    except DBAPIError as caught:
        audit_error = caught

    async with caller_transaction(session_factory, caller_scope) as session:
        event_count = await session.execute(
            text("SELECT count(*) FROM kernel_events.domain_events WHERE event_id = :event_id"),
            {"event_id": event_id},
        )
        audit_count = await session.execute(
            text("SELECT count(*) FROM kernel_audit.audit_records WHERE event_id = :event_id"),
            {"event_id": event_id},
        )
        audits = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event_id
        )
        assert event_error is not None
        assert audit_error is not None
        assert getattr(event_error.orig, "sqlstate", None) in {"23514", "22023"}
        assert getattr(audit_error.orig, "sqlstate", None) in {"23514", "A0002"}
        assert event_count.scalar_one() == 0
        assert audit_count.scalar_one() == 0
        assert audits == []
        replayed = await EventLogRepository(session).replay(event.aggregate)
        assert [item.event_id for item in replayed] == [event.event_id]

    async with caller_transaction(session_factory, caller_scope) as session:
        retained = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event.event_id
        )
        assert len(retained) == 1
        assert retained[0].event_aggregate_id == event.aggregate.aggregate_id


@pytest.mark.asyncio
async def test_events_and_audit_text_columns_use_c_collation(kernel_postgres) -> None:
    tables = (
        "_ars_migration_history",
        "aggregate_heads",
        "domain_events",
        "outbox_publications",
        "consumer_cursors",
        "consumer_inbox",
        "consumer_gaps",
        "consumer_conflicts",
        "audit_records",
    )
    constraints = {
        "aggregate_scope_format",
        "aggregate_id_format",
        "event_scope_format",
        "event_aggregate_id_format",
        "event_id_format",
        "outbox_scope_format",
        "outbox_aggregate_id_format",
        "outbox_event_id_format",
        "cursor_scope_format",
        "cursor_aggregate_id_format",
        "inbox_scope_format",
        "inbox_aggregate_id_format",
        "inbox_event_id_format",
        "gap_scope_format",
        "gap_aggregate_id_format",
        "gap_event_id_format",
        "conflict_scope_format",
        "conflict_aggregate_id_format",
        "conflict_event_id_format",
        "audit_scope_format",
        "audit_event_id_format",
        "audit_event_aggregate_id_format",
    }
    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.begin() as connection:
            result = await connection.execute(
                text(
                    "SELECT table_schema, table_name, column_name, collation_name "
                    "FROM information_schema.columns "
                    "WHERE table_schema IN ('kernel_events', 'kernel_audit') "
                    "AND table_name = ANY(CAST(:tables AS text[])) AND data_type = 'text' "
                    "AND (collation_name IS NULL OR collation_name <> 'C')"
                ),
                {"tables": tables},
            )
            assert result.mappings().all() == []
            present = await connection.execute(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE connamespace IN ("
                    "SELECT oid FROM pg_namespace "
                    "WHERE nspname IN ('kernel_events', 'kernel_audit')"
                    ") "
                    "AND conname = ANY(CAST(:constraints AS text[]))"
                ),
                {"constraints": tuple(constraints)},
            )
            assert set(present.scalars().all()) == constraints
    finally:
        await engine.dispose()
