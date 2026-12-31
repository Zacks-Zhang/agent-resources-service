"""基础设施门禁：memory_app 最小授权、迁移历史隔离与 revision/event 不可变 trigger。"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import pytest
from memory.manual.runtime import DATABASE, LOCAL_PASSWORD, MemoryPostgres, caller_transaction
from memory.manual.support import CALLER_A, NOW, ItemSeed, seed_items, seed_space
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.contracts.canonicalization import canonical_bytes

pytestmark = pytest.mark.asyncio

ALL_TABLE_PRIVILEGES = (
    "DELETE",
    "INSERT",
    "REFERENCES",
    "SELECT",
    "TRIGGER",
    "TRUNCATE",
    "UPDATE",
)
TABLE_PRIVILEGES: dict[str, tuple[str, ...]] = {
    "memory_spaces": ("INSERT", "SELECT", "UPDATE"),
    "memory_episodes": ("INSERT", "SELECT"),
    "memory_items": ("INSERT", "SELECT", "UPDATE"),
    "memory_provenance": ("INSERT", "SELECT"),
    "memory_revisions": ("INSERT", "SELECT"),
    "memory_tasks": ("INSERT", "SELECT", "UPDATE"),
    "memory_export_artifacts": ("DELETE", "INSERT", "SELECT"),
    "memory_events": ("INSERT", "SELECT"),
    "memory_idempotency": ("DELETE", "INSERT", "SELECT"),
    "memory_task_reconciliation_leases": ("INSERT", "SELECT", "UPDATE"),
    "memory_task_authorization_bindings": ("INSERT", "SELECT"),
    "_ars_migration_history": (),
}
REVISION_IMMUTABLE_COLUMNS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "item_id",
    "revision",
    "parent_revision",
    "change_type",
    "content",
    "valid_from",
    "valid_until",
    "importance",
    "item_status",
    "reason",
    "actor_ref",
    "created_at",
)
EVENT_ID = "event-1"
EVENT_TRACE_ID = "a" * 32
EVENT_PAYLOAD_SOURCE = '{"space_id":"space-1"}'
EVENT_PAYLOAD_JCS = canonical_bytes({"space_id": "space-1"})
EVENT_PAYLOAD_HASH = "sha256:" + hashlib.sha256(EVENT_PAYLOAD_JCS).hexdigest()


async def _rows(postgres: MemoryPostgres, statement: str, **params: Any) -> list[tuple[Any, ...]]:
    async with postgres.admin_engine.connect() as connection:
        result = await connection.execute(text(statement), params or None)
        return [tuple(row) for row in result]


async def _scalar(postgres: MemoryPostgres, statement: str, **params: Any) -> Any:
    async with postgres.admin_engine.connect() as connection:
        return await connection.scalar(text(statement), params or None)


async def _connect(postgres: MemoryPostgres, user: str) -> Any:
    url = f"postgresql://{user}:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{DATABASE}"
    return await asyncpg.connect(url)


async def _seed_item(postgres: MemoryPostgres) -> UUID:
    item_id = uuid4()
    await seed_space(postgres, CALLER_A, "space-1")
    await seed_items(postgres, CALLER_A, [ItemSeed("space-1", "needle", 1)], item_ids=[item_id])
    return item_id


async def _insert_revision(
    postgres: MemoryPostgres,
    item_id: UUID,
    revision: int = 1,
    state: str = "current",
    resolution: str = "accepted",
) -> None:
    async with caller_transaction(postgres.app_factory, CALLER_A) as session:
        await session.execute(
            text(
                """
                INSERT INTO memory.memory_revisions (
                    tenant_id, caller_id, space_id, item_id, revision, parent_revision,
                    change_type, state, resolution, content, valid_from, valid_until,
                    importance, item_status, reason, actor_ref, created_at
                ) VALUES (
                    :tenant_id, :caller_id, 'space-1', :item_id, :revision, :parent_revision,
                    :change_type, :state, :resolution, 'needle', :valid_from, NULL,
                    1, 'active', 'created', 'caller:caller-a', :created_at
                )
                """
            ),
            {
                "tenant_id": CALLER_A.tenant_id,
                "caller_id": CALLER_A.caller_id,
                "item_id": item_id,
                "revision": revision,
                "parent_revision": None if revision == 1 else revision - 1,
                "change_type": "create" if revision == 1 else "update",
                "state": state,
                "resolution": resolution,
                "valid_from": NOW - timedelta(days=1),
                "created_at": NOW,
            },
        )


async def _insert_event(postgres: MemoryPostgres, event_id: str = EVENT_ID) -> None:
    async with caller_transaction(postgres.app_factory, CALLER_A) as session:
        await session.execute(
            text(
                """
                INSERT INTO memory.memory_events (
                    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id,
                    event_type, occurred_at, schema_version, trace_id, payload_source,
                    payload_jcs, payload_hash, published_at
                ) VALUES (
                    'memory', :tenant_id, :caller_id, 'space-1', 1, :event_id,
                    'memory.space.created', :occurred_at, '1.0', :trace_id,
                    :payload_source, :payload_jcs, :payload_hash, NULL
                )
                """
            ),
            {
                "tenant_id": CALLER_A.tenant_id,
                "caller_id": CALLER_A.caller_id,
                "event_id": event_id,
                "occurred_at": NOW,
                "trace_id": EVENT_TRACE_ID,
                "payload_source": EVENT_PAYLOAD_SOURCE,
                "payload_jcs": EVENT_PAYLOAD_JCS,
                "payload_hash": EVENT_PAYLOAD_HASH,
            },
        )


async def _expect_immutable(connection: Any, scoped: bool, statement: str, *args: Any) -> None:
    transaction = connection.transaction()
    await transaction.start()
    try:
        if scoped:
            await connection.execute(
                "SELECT set_config('app.tenant_id', $1, true)", CALLER_A.tenant_id
            )
            await connection.execute(
                "SELECT set_config('app.caller_id', $1, true)", CALLER_A.caller_id
            )
        with pytest.raises(asyncpg.PostgresError) as error:
            await connection.execute(statement, *args)
        assert getattr(error.value, "sqlstate", None) == "55000"
    finally:
        await transaction.rollback()


async def test_memory_app_has_exactly_required_table_privileges(
    memory_postgres: MemoryPostgres,
) -> None:
    tables = await _rows(
        memory_postgres, "SELECT tablename FROM pg_tables WHERE schemaname = 'memory'"
    )
    assert {row[0] for row in tables} == set(TABLE_PRIVILEGES)
    grants = await _rows(
        memory_postgres,
        "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
        "WHERE table_schema = 'memory' AND grantee = 'memory_app'",
    )
    actual: dict[str, list[str]] = {name: [] for name in TABLE_PRIVILEGES}
    for table, privilege in grants:
        actual[table].append(privilege)
    assert {name: tuple(sorted(values)) for name, values in actual.items()} == TABLE_PRIVILEGES
    for table, expected in TABLE_PRIVILEGES.items():
        for privilege in ALL_TABLE_PRIVILEGES:
            granted = await _scalar(
                memory_postgres,
                f"SELECT has_table_privilege('memory_app', 'memory.{table}', '{privilege}')",
            )
            assert granted is (privilege in expected), (table, privilege)
    assert (
        await _scalar(
            memory_postgres,
            "SELECT has_table_privilege('memory_app', 'memory.memory_revisions', 'UPDATE')",
        )
        is False
    )
    assert (
        await _scalar(
            memory_postgres,
            "SELECT has_any_column_privilege('memory_app', 'memory.memory_revisions', 'UPDATE')",
        )
        is True
    )
    for column in ("state", "resolution"):
        granted = await _scalar(
            memory_postgres,
            "SELECT has_column_privilege('memory_app', 'memory.memory_revisions', "
            f"'{column}', 'UPDATE')",
        )
        assert granted is True, column


async def test_memory_app_cannot_select_insert_update_or_delete_migration_history(
    memory_postgres: MemoryPostgres,
) -> None:
    for privilege in ALL_TABLE_PRIVILEGES:
        granted = await _scalar(
            memory_postgres,
            "SELECT has_table_privilege('memory_app', 'memory._ars_migration_history', "
            f"'{privilege}')",
        )
        assert granted is False, privilege
    grants = await _rows(
        memory_postgres,
        "SELECT privilege_type FROM information_schema.role_table_grants "
        "WHERE table_schema = 'memory' AND table_name = '_ars_migration_history' "
        "AND grantee = 'memory_app'",
    )
    assert grants == []
    history_sql = (
        "SELECT phase, revision, file_name FROM memory._ars_migration_history "
        "ORDER BY phase, revision::integer"
    )
    before = await _rows(memory_postgres, history_sql)
    assert ("expand", "5", "0005_database_immutability_and_grants.expand.sql") in before
    for statement in (
        "SELECT phase FROM memory._ars_migration_history",
        "INSERT INTO memory._ars_migration_history (phase, revision, checksum, file_name) "
        "VALUES ('expand', '999', 'checksum', '999_probe.expand.sql')",
        "UPDATE memory._ars_migration_history SET file_name = 'tampered'",
        "DELETE FROM memory._ars_migration_history",
    ):
        with pytest.raises(DBAPIError):
            async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
                await session.execute(text(statement))
    assert await _rows(memory_postgres, history_sql) == before


async def test_memory_app_can_only_update_revision_state_and_resolution(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    item_id = await _seed_item(memory_postgres)
    await _insert_revision(memory_postgres, item_id, 1)
    await _insert_revision(memory_postgres, item_id, 2, "competing", "pending")
    async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
        await session.execute(
            text(
                "UPDATE memory.memory_revisions SET state = 'superseded', "
                "resolution = 'accepted' WHERE item_id = :item_id AND revision = 1"
            ),
            {"item_id": item_id},
        )
        await session.execute(
            text(
                "UPDATE memory.memory_revisions SET resolution = 'rejected' "
                "WHERE item_id = :item_id AND revision = 2"
            ),
            {"item_id": item_id},
        )
    rows_sql = (
        "SELECT revision, state, resolution FROM memory.memory_revisions "
        "WHERE item_id = :item_id ORDER BY revision"
    )
    assert await _rows(memory_postgres, rows_sql, item_id=item_id) == [
        (1, "superseded", "accepted"),
        (2, "competing", "rejected"),
    ]
    for column in REVISION_IMMUTABLE_COLUMNS:
        granted = await _scalar(
            memory_postgres,
            "SELECT has_column_privilege('memory_app', 'memory.memory_revisions', "
            f"'{column}', 'UPDATE')",
        )
        assert granted is False, column
    for column in REVISION_IMMUTABLE_COLUMNS:
        with pytest.raises(DBAPIError):
            async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
                await session.execute(
                    text(
                        f"UPDATE memory.memory_revisions SET {column} = {column} "
                        "WHERE item_id = :item_id AND revision = 1"
                    ),
                    {"item_id": item_id},
                )
    with pytest.raises(DBAPIError):
        async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
            await session.execute(
                text("DELETE FROM memory.memory_revisions WHERE item_id = :item_id"),
                {"item_id": item_id},
            )
    assert await _rows(
        memory_postgres,
        "SELECT revision FROM memory.memory_revisions WHERE item_id = :item_id ORDER BY revision",
        item_id=item_id,
    ) == [(1,), (2,)]


async def test_trigger_rejects_revision_content_change_and_delete_even_for_owner(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    owner = await _scalar(
        memory_postgres,
        "SELECT relowner::regrole::text FROM pg_class "
        "WHERE oid = 'memory.memory_revisions'::regclass",
    )
    assert owner == "memory_migrator"
    item_id = await _seed_item(memory_postgres)
    other_item_id = uuid4()
    await seed_items(
        memory_postgres,
        CALLER_A,
        [ItemSeed("space-1", "other", 1)],
        item_ids=[other_item_id],
    )
    await _insert_revision(memory_postgres, item_id, 1)
    async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
        await session.execute(
            text(
                "UPDATE memory.memory_revisions SET state = 'superseded', "
                "resolution = 'accepted' WHERE item_id = :item_id AND revision = 1"
            ),
            {"item_id": item_id},
        )
    mutations = (
        ("tenant_id", "'tenant-2'"),
        ("caller_id", "'caller-b'"),
        ("space_id", "'space-2'"),
        ("item_id", f"'{other_item_id}'"),
        ("revision", "2"),
        ("parent_revision", "2"),
        ("change_type", "'update'"),
        ("content", "'tampered content'"),
        ("valid_from", "valid_from - interval '1 second'"),
        ("valid_until", "valid_from + interval '1 day'"),
        ("importance", "99"),
        ("item_status", "'invalidated'"),
        ("reason", "'tampered reason'"),
        ("actor_ref", "'tampered:actor'"),
        ("created_at", "created_at - interval '1 second'"),
    )
    for user in ("memory_migrator", "ars_admin"):
        connection = await _connect(memory_postgres, user)
        try:
            scoped = user != "ars_admin"
            for column, expression in mutations:
                await _expect_immutable(
                    connection,
                    scoped,
                    f"UPDATE memory.memory_revisions SET {column} = {expression} "
                    "WHERE tenant_id = $1 AND caller_id = $2 AND item_id = $3 "
                    "AND revision = 1",
                    CALLER_A.tenant_id,
                    CALLER_A.caller_id,
                    item_id,
                )
            await _expect_immutable(
                connection,
                scoped,
                "DELETE FROM memory.memory_revisions "
                "WHERE tenant_id = $1 AND caller_id = $2 AND item_id = $3 AND revision = 1",
                CALLER_A.tenant_id,
                CALLER_A.caller_id,
                item_id,
            )
        finally:
            await connection.close()
    assert await _rows(
        memory_postgres,
        "SELECT content, state, resolution FROM memory.memory_revisions "
        "WHERE item_id = :item_id AND revision = 1",
        item_id=item_id,
    ) == [("needle", "superseded", "accepted")]


async def test_trigger_rejects_event_identity_payload_hash_change_and_delete_even_for_owner(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    await _insert_event(memory_postgres)
    mutations = (
        ("event_id", "'event-tampered'"),
        ("aggregate_id", "'aggregate-tampered'"),
        ("aggregate_seq", "2"),
        ("event_type", "'memory.tampered'"),
        ("occurred_at", "occurred_at - interval '1 second'"),
        ("schema_version", "'v2'"),
        ("trace_id", "'" + "f" * 32 + "'"),
        ("payload_source", "'{\"tampered\":true}'"),
        ("payload_jcs", "pg_catalog.decode('7b7d', 'hex')"),
        ("payload_hash", "'sha256:" + "b" * 64 + "'"),
        ("published_at", "occurred_at"),
    )
    for user in ("memory_migrator", "ars_admin"):
        connection = await _connect(memory_postgres, user)
        try:
            scoped = user != "ars_admin"
            for column, expression in mutations:
                await _expect_immutable(
                    connection,
                    scoped,
                    f"UPDATE memory.memory_events SET {column} = {expression} "
                    "WHERE tenant_id = $1 AND caller_id = $2 AND event_id = $3",
                    CALLER_A.tenant_id,
                    CALLER_A.caller_id,
                    EVENT_ID,
                )
            await _expect_immutable(
                connection,
                scoped,
                "DELETE FROM memory.memory_events "
                "WHERE tenant_id = $1 AND caller_id = $2 AND event_id = $3",
                CALLER_A.tenant_id,
                CALLER_A.caller_id,
                EVENT_ID,
            )
        finally:
            await connection.close()
    assert await _rows(
        memory_postgres,
        "SELECT event_id, aggregate_id, aggregate_seq, event_type, schema_version, "
        "trace_id, payload_hash, payload_source, payload_jcs, published_at "
        "FROM memory.memory_events WHERE tenant_id = :tenant_id AND caller_id = :caller_id",
        tenant_id=CALLER_A.tenant_id,
        caller_id=CALLER_A.caller_id,
    ) == [
        (
            EVENT_ID,
            "space-1",
            1,
            "memory.space.created",
            "1.0",
            EVENT_TRACE_ID,
            EVENT_PAYLOAD_HASH,
            EVENT_PAYLOAD_SOURCE,
            EVENT_PAYLOAD_JCS,
            None,
        )
    ]


async def test_memory_app_has_no_event_update_delete_privilege(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    for privilege, expected in (
        ("SELECT", True),
        ("INSERT", True),
        ("UPDATE", False),
        ("DELETE", False),
    ):
        granted = await _scalar(
            memory_postgres,
            f"SELECT has_table_privilege('memory_app', 'memory.memory_events', '{privilege}')",
        )
        assert granted is expected, privilege
    await _insert_event(memory_postgres)
    for statement in (
        "UPDATE memory.memory_events SET payload_hash = payload_hash WHERE event_id = :event_id",
        "DELETE FROM memory.memory_events WHERE event_id = :event_id",
    ):
        with pytest.raises(DBAPIError):
            async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
                await session.execute(text(statement), {"event_id": EVENT_ID})
    async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
        count = await session.scalar(text("SELECT count(*) FROM memory.memory_events"))
    assert count == 1
