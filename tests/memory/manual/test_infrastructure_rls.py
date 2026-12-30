"""基础设施门禁：迁移历史、FORCED RLS、跨 caller 不可见与 generated tsvector/GIN。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from memory.manual.runtime import MemoryPostgres, caller_transaction
from memory.manual.support import CALLER_A, CALLER_B, NOW, ItemSeed, seed_items
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.domains.memory.domain import CallerScope

pytestmark = pytest.mark.asyncio

CALLER_TABLES = {
    "memory_spaces",
    "memory_episodes",
    "memory_items",
    "memory_provenance",
    "memory_revisions",
    "memory_tasks",
    "memory_export_artifacts",
    "memory_events",
    "memory_idempotency",
    "memory_task_reconciliation_leases",
    "memory_task_authorization_bindings",
}
MIGRATION_DIRECTORY = Path(__file__).resolve().parents[3] / "migrations" / "memory"


async def _insert_space(postgres: MemoryPostgres, scope: CallerScope, space_id: str) -> None:
    async with caller_transaction(postgres.app_factory, scope) as session:
        await session.execute(
            text(
                """
                INSERT INTO memory.memory_spaces (
                    tenant_id, caller_id, space_id, status, retention_days, revision,
                    forgotten_at, created_at, updated_at
                ) VALUES (:tenant_id, :caller_id, :space_id, 'active', NULL, 1, NULL, :now, :now)
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "space_id": space_id,
                "now": NOW,
            },
        )


async def _rows(postgres: MemoryPostgres, statement: str) -> list[Any]:
    async with postgres.admin_engine.connect() as connection:
        return [tuple(row) for row in await connection.execute(text(statement))]


async def test_migration_history_records_expand_phase(memory_postgres: MemoryPostgres) -> None:
    rows = await _rows(
        memory_postgres,
        "SELECT phase, revision, file_name FROM memory._ars_migration_history "
        "ORDER BY phase, revision::integer",
    )
    migrations = sorted(
        MIGRATION_DIRECTORY.glob("*.expand.sql"),
        key=lambda path: int(path.name.split("_", 1)[0]),
    )
    expected = [("expand", str(int(path.name.split("_", 1)[0])), path.name) for path in migrations]
    assert rows == expected


async def test_every_caller_table_enables_and_forces_rls(memory_postgres: MemoryPostgres) -> None:
    rows = await _rows(
        memory_postgres,
        """
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'memory' AND c.relkind = 'r'
          AND c.relname <> '_ars_migration_history'
        """,
    )
    flags = {name: (enabled, forced) for name, enabled, forced in rows}
    assert set(flags) == CALLER_TABLES
    assert all(value == (True, True) for value in flags.values())


async def test_reconciliation_lease_table_has_minimal_runtime_grants(
    memory_postgres: MemoryPostgres,
) -> None:
    rows = await _rows(
        memory_postgres,
        "SELECT privilege_type FROM information_schema.role_table_grants "
        "WHERE table_schema='memory' AND table_name='memory_task_reconciliation_leases' "
        "AND grantee='memory_app' ORDER BY privilege_type",
    )
    assert [row[0] for row in rows] == ["INSERT", "SELECT", "UPDATE"]


async def test_task_authorization_binding_table_has_minimal_grants_and_trigger(
    memory_postgres: MemoryPostgres,
) -> None:
    privileges = await _rows(
        memory_postgres,
        "SELECT privilege_type FROM information_schema.role_table_grants "
        "WHERE table_schema='memory' AND table_name='memory_task_authorization_bindings' "
        "AND grantee='memory_app' ORDER BY privilege_type",
    )
    triggers = await _rows(
        memory_postgres,
        "SELECT tgname FROM pg_trigger "
        "WHERE tgrelid='memory.memory_task_authorization_bindings'::regclass "
        "AND NOT tgisinternal ORDER BY tgname",
    )
    assert [row[0] for row in privileges] == ["INSERT", "SELECT"]
    assert [row[0] for row in triggers] == ["memory_task_authorization_bindings_immutable"]


async def test_memory_app_without_caller_settings_reads_nothing(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    await _insert_space(memory_postgres, CALLER_A, "space-1")
    await seed_items(memory_postgres, CALLER_A, [ItemSeed("space-1", "needle", 1)])
    async with memory_postgres.app_factory() as session:
        spaces = await session.scalar(text("SELECT count(*) FROM memory.memory_spaces"))
        items = await session.scalar(text("SELECT count(*) FROM memory.memory_items"))
    assert spaces == 0
    assert items == 0
    async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
        visible = await session.scalar(text("SELECT count(*) FROM memory.memory_items"))
    assert visible == 1


async def test_caller_a_cannot_see_caller_b_rows(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    await _insert_space(memory_postgres, CALLER_B, "space-1")
    await seed_items(memory_postgres, CALLER_B, [ItemSeed("space-1", "needle", 1)])
    async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
        hidden = await session.scalar(text("SELECT count(*) FROM memory.memory_items"))
    async with caller_transaction(memory_postgres.app_factory, CALLER_B) as session:
        own = await session.scalar(text("SELECT count(*) FROM memory.memory_items"))
    assert hidden == 0
    assert own == 1


async def test_rls_rejects_cross_caller_writes(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    async with caller_transaction(memory_postgres.app_factory, CALLER_A) as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    """
                    INSERT INTO memory.memory_spaces (
                        tenant_id, caller_id, space_id, status, revision, created_at, updated_at
                    ) VALUES (:tenant_id, :caller_id, 'space-1', 'active', 1, :now, :now)
                    """
                ),
                {
                    "tenant_id": CALLER_B.tenant_id,
                    "caller_id": CALLER_B.caller_id,
                    "now": NOW,
                },
            )


async def test_content_tsv_is_generated_and_gin_indexed(memory_postgres: MemoryPostgres) -> None:
    columns = await _rows(
        memory_postgres,
        """
        SELECT is_generated, generation_expression
        FROM information_schema.columns
        WHERE table_schema = 'memory' AND table_name = 'memory_items'
          AND column_name = 'content_tsv'
        """,
    )
    assert len(columns) == 1
    assert columns[0][0] == "ALWAYS"
    assert "to_tsvector('simple'" in columns[0][1]
    indexes = await _rows(
        memory_postgres,
        """
        SELECT indexdef FROM pg_indexes
        WHERE schemaname = 'memory' AND tablename = 'memory_items'
        """,
    )
    assert any("USING gin (content_tsv)" in definition for (definition,) in indexes)
