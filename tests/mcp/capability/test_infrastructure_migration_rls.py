"""迁移可重复执行与 RLS 强制隔离。"""

from __future__ import annotations

import pytest
from mcp.capability.infrastructure_support import OTHER_SCOPE, SCOPE
from mcp.capability.runtime import _run_migration, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.domains.mcp.domain.scope import CallerScope

CALLER_TABLES = (
    "capability_snapshots",
    "capability_mappings",
    "alias_map_entries",
    "mapping_migrations",
    "route_availability_overlays",
    "route_availability_entries",
    "capability_view_heads",
    "workspace_binding_configs",
    "workspace_view_configs",
    "refresh_tasks",
    "refresh_requests",
)


def test_migration_replay_is_a_noop(mcp_postgres) -> None:
    repository = mcp_postgres.compose_file.parents[2]
    result = _run_migration(mcp_postgres.project, mcp_postgres.compose_file, repository)
    assert result.returncode == 0


@pytest.mark.asyncio
async def test_caller_tables_enable_and_force_rls(clean_mcp, mcp_postgres) -> None:
    async with mcp_postgres.admin_engine.connect() as connection:
        rows = await connection.execute(
            text(
                """
                SELECT relname, relrowsecurity, relforcerowsecurity
                FROM pg_class JOIN pg_namespace ON pg_namespace.oid = pg_class.relnamespace
                WHERE pg_namespace.nspname = 'mcp' AND relkind = 'r'
                """
            )
        )
        flags = {row[0]: (row[1], row[2]) for row in rows}
    for table in CALLER_TABLES:
        assert flags[table] == (True, True), table


@pytest.mark.asyncio
async def test_rls_hides_other_caller_rows(clean_mcp, mcp_postgres) -> None:
    scope = OTHER_SCOPE
    async with caller_transaction(mcp_postgres.app_factory, scope) as session:
        await session.execute(
            text(
                """
                INSERT INTO mcp.workspace_view_configs (
                    tenant_id, caller_id, workspace_id,
                    exposure_config_revision, alias_config_revision
                ) VALUES (:tenant_id, :caller_id, :workspace_id, 7, 8)
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "workspace_id": scope.workspace_id,
            },
        )
    async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
        visible = await session.scalar(text("SELECT count(*) FROM mcp.workspace_view_configs"))
    assert visible == 0


@pytest.mark.asyncio
async def test_rls_rejects_cross_caller_writes(clean_mcp, mcp_postgres) -> None:
    async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    """
                    INSERT INTO mcp.workspace_view_configs (
                        tenant_id, caller_id, workspace_id,
                        exposure_config_revision, alias_config_revision
                    ) VALUES (:tenant_id, :caller_id, :workspace_id, 1, 1)
                    """
                ),
                {
                    "tenant_id": OTHER_SCOPE.tenant_id,
                    "caller_id": OTHER_SCOPE.caller_id,
                    "workspace_id": OTHER_SCOPE.workspace_id,
                },
            )


def test_scope_key_is_a_stable_triple() -> None:
    scope = CallerScope(tenant_id="tenant-1", caller_id="caller-a", workspace_id="ws-1")
    assert scope.key == ("tenant-1", "caller-a", "ws-1")
