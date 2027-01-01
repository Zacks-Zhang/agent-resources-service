"""迁移可重复执行、三元组 RLS 强制隔离与运行时最小授权。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest
from mcp.capability.infrastructure_support import (
    OTHER_SCOPE,
    SCOPE,
    accept_candidate,
    bindings,
    candidate,
    facts_factory,
)
from mcp.capability.runtime import McpPostgres, _run_migration, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.domains.mcp.application.ports import ExpectedBase, SnapshotPublication
from ars.domains.mcp.domain.identity import source_set_digest
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresCapabilityViewRepository,
)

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
    "capability_view_events",
    "capability_view_event_cursors",
    "capability_view_event_inbox",
    "capability_view_event_gaps",
    "capability_view_event_conflicts",
)
IMMUTABLE_TABLES = (
    "capability_snapshots",
    "capability_mappings",
    "alias_map_entries",
    "mapping_migrations",
    "route_availability_overlays",
    "route_availability_entries",
)
WORKSPACE_TWO = CallerScope(tenant_id="tenant-1", caller_id="caller-a", workspace_id="ws-2")
DIGEST = "sha256:" + "a" * 64
CONFIG_INSERT = (
    "INSERT INTO mcp.workspace_view_configs "
    "(tenant_id, caller_id, workspace_id, exposure_config_revision, alias_config_revision) "
    "VALUES (:tenant_id, :caller_id, :workspace_id, 0, 0)"
)


def _sqlstate(error: DBAPIError) -> str | None:
    original: Any = error.orig
    return getattr(original, "sqlstate", None) or getattr(
        getattr(original, "__cause__", None), "sqlstate", None
    )


def _params(scope: CallerScope, **extra: str) -> dict[str, str]:
    return {
        "tenant_id": scope.tenant_id,
        "caller_id": scope.caller_id,
        "workspace_id": scope.workspace_id,
        **extra,
    }


async def _run(
    mcp_postgres: McpPostgres,
    scope: CallerScope,
    statement: str,
    parameters: Mapping[str, str] | None = None,
) -> int:
    async with caller_transaction(mcp_postgres.app_factory, scope) as session:
        result = await session.execute(text(statement), parameters or {})
        return int(getattr(result, "rowcount", 0))


async def _denied(
    mcp_postgres: McpPostgres,
    scope: CallerScope,
    statement: str,
    parameters: Mapping[str, str] | None = None,
) -> None:
    with pytest.raises(DBAPIError) as caught:
        async with caller_transaction(mcp_postgres.app_factory, scope) as session:
            await session.execute(text(statement), parameters or {})
    assert _sqlstate(caught.value) == "42501"


async def _publish(
    mcp_postgres: McpPostgres, scope: CallerScope
) -> PostgresCapabilityViewRepository:
    await PostgresBindingConfigRepository(mcp_postgres.app_factory).replace_bindings(
        scope, bindings()
    )
    repository = PostgresCapabilityViewRepository(mcp_postgres.app_factory)
    publication = SnapshotPublication(
        candidate=replace(
            candidate(),
            source_set_digest=source_set_digest(
                workspace_id=scope.workspace_id,
                bindings=bindings(),
                exposure_config_revision=0,
                alias_config_revision=0,
            ),
        ),
        expected=ExpectedBase(0, 0, 0),
        actor="tester",
        facts_factory=facts_factory(),
        candidate_validator=accept_candidate,
    )
    await repository.publish_snapshot(scope, publication=publication)
    return repository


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
async def test_mcp_functions_are_minimal_and_workspace_scoped(clean_mcp, mcp_postgres) -> None:
    async with mcp_postgres.admin_engine.connect() as connection:
        rows = (
            await connection.execute(
                text(
                    """
                    SELECT p.proname,
                           has_function_privilege('mcp_app', p.oid, 'EXECUTE') AS app_exec,
                           EXISTS (
                               SELECT 1 FROM aclexplode(
                                   COALESCE(p.proacl, acldefault('f', p.proowner))
                               ) AS acl
                               WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
                           ) AS public_exec
                    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'mcp'
                    """
                )
            )
        ).mappings()
        privileges = {row["proname"]: (row["app_exec"], row["public_exec"]) for row in rows}
    assert set(privileges) == {
        "is_digest",
        "configured_setting",
        "caller_workspace_scope_matches",
        "verify_capability_view_event_inbox",
    }
    for name in ("is_digest", "configured_setting", "caller_workspace_scope_matches"):
        assert privileges[name] == (True, False), name
    assert privileges["verify_capability_view_event_inbox"] == (False, False)


@pytest.mark.asyncio
async def test_rls_isolates_workspaces_for_same_caller(clean_mcp, mcp_postgres) -> None:
    await _run(mcp_postgres, WORKSPACE_TWO, CONFIG_INSERT, _params(WORKSPACE_TWO))
    repository = await _publish(mcp_postgres, WORKSPACE_TWO)
    async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
        visible = await session.scalar(text("SELECT count(*) FROM mcp.workspace_view_configs"))
    assert visible == 0
    async with caller_transaction(mcp_postgres.app_factory, WORKSPACE_TWO) as session:
        own = await session.scalar(text("SELECT count(*) FROM mcp.workspace_view_configs"))
    assert own == 1
    with pytest.raises(DBAPIError) as caught:
        async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
            await session.execute(text(CONFIG_INSERT), _params(WORKSPACE_TWO))
    assert _sqlstate(caught.value) == "42501"
    assert await repository.load_head(SCOPE) is None
    assert await repository.load_snapshot(SCOPE, 1) is None
    assert await repository.load_overlay(SCOPE, 1, 1) is None
    head = await repository.load_head(WORKSPACE_TWO)
    assert head is not None and head.head_epoch == 1


@pytest.mark.asyncio
async def test_rls_requires_workspace_setting(clean_mcp, mcp_postgres) -> None:
    await _run(mcp_postgres, SCOPE, CONFIG_INSERT, _params(SCOPE))

    async def caller_only(session: Any) -> None:
        for setting, value in (
            ("app.tenant_id", SCOPE.tenant_id),
            ("app.caller_id", SCOPE.caller_id),
        ):
            await session.execute(
                text(f"SELECT set_config('{setting}', :value, true)"), {"value": value}
            )

    async with mcp_postgres.app_factory() as session, session.begin():
        await caller_only(session)
        visible = await session.scalar(text("SELECT count(*) FROM mcp.workspace_view_configs"))
    assert visible == 0
    with pytest.raises(DBAPIError) as caught:
        async with mcp_postgres.app_factory() as session, session.begin():
            await caller_only(session)
            await session.execute(text(CONFIG_INSERT), _params(SCOPE))
    assert _sqlstate(caught.value) == "42501"


@pytest.mark.asyncio
async def test_rls_hides_other_caller_rows(clean_mcp, mcp_postgres) -> None:
    scope = OTHER_SCOPE
    async with caller_transaction(mcp_postgres.app_factory, scope) as session:
        await session.execute(
            text(CONFIG_INSERT),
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
                text(CONFIG_INSERT),
                {
                    "tenant_id": OTHER_SCOPE.tenant_id,
                    "caller_id": OTHER_SCOPE.caller_id,
                    "workspace_id": OTHER_SCOPE.workspace_id,
                },
            )


@pytest.mark.parametrize("table", IMMUTABLE_TABLES)
@pytest.mark.asyncio
async def test_runtime_role_cannot_mutate_immutable_tables(clean_mcp, mcp_postgres, table) -> None:
    await _denied(mcp_postgres, SCOPE, f"UPDATE mcp.{table} SET tenant_id = tenant_id")
    await _denied(mcp_postgres, SCOPE, f"DELETE FROM mcp.{table}")


@pytest.mark.asyncio
async def test_events_only_allow_publication_marker_updates(clean_mcp, mcp_postgres) -> None:
    insert_event = (
        "INSERT INTO mcp.capability_view_events "
        "(domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, event_type, "
        "occurred_at, schema_version, trace_id, payload_json, payload_hash) VALUES "
        "('mcp', :tenant_id, :caller_id, :workspace_id, 1, 'evt-1', "
        "'mcp.capability_view.published', now(), '1.0.0', "
        "'0123456789abcdef0123456789abcdef', CAST('{}' AS jsonb), :payload_hash)"
    )
    assert await _run(mcp_postgres, SCOPE, insert_event, _params(SCOPE, payload_hash=DIGEST)) == 1
    for statement in (
        "UPDATE mcp.capability_view_events SET payload_json = payload_json "
        "WHERE event_id = 'evt-1'",
        "UPDATE mcp.capability_view_events SET payload_hash = payload_hash "
        "WHERE event_id = 'evt-1'",
        "DELETE FROM mcp.capability_view_events",
    ):
        await _denied(mcp_postgres, SCOPE, statement)
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "UPDATE mcp.capability_view_events SET published_at = now() WHERE event_id = 'evt-1'",
        )
        == 1
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "UPDATE mcp.capability_view_events SET lease_owner = 'relay-a', "
            "lease_epoch = lease_epoch + 1, lease_expires_at = now() + interval '1 minute' "
            "WHERE event_id = 'evt-1'",
        )
        == 1
    )


@pytest.mark.asyncio
async def test_signing_key_tables_are_append_only(clean_mcp, mcp_postgres) -> None:
    async with mcp_postgres.app_factory() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO mcp.signing_keys (key_id, key_revision, public_key_jwk, state, "
                "not_before, not_after, created_at) VALUES ('key-1', 1, CAST('{}' AS jsonb), "
                "'ACTIVE', now(), now() + interval '1 day', now())"
            )
        )
        await session.execute(
            text(
                "INSERT INTO mcp.signing_key_events (event_id, key_id, key_revision, state, "
                "effective_at, reason, evidence_ref, payload_hash, created_at) VALUES "
                "('event-1', 'key-1', 1, 'ACTIVE', now(), 'registered', 'evidence', "
                ":payload_hash, now())"
            ),
            {"payload_hash": DIGEST},
        )
    for table in ("signing_keys", "signing_key_events"):
        await _denied(mcp_postgres, SCOPE, f"UPDATE mcp.{table} SET state = state")
        await _denied(mcp_postgres, SCOPE, f"DELETE FROM mcp.{table}")


@pytest.mark.asyncio
async def test_migration_history_is_invisible_to_runtime_role(clean_mcp, mcp_postgres) -> None:
    for statement in (
        "SELECT count(*) FROM mcp._ars_migration_history",
        "INSERT INTO mcp._ars_migration_history (phase, revision, checksum, file_name) "
        "VALUES ('expand', '9999', 'x', 'x.sql')",
        "UPDATE mcp._ars_migration_history SET file_name = file_name",
        "DELETE FROM mcp._ars_migration_history",
    ):
        await _denied(mcp_postgres, SCOPE, statement)


@pytest.mark.asyncio
async def test_user_and_head_tables_keep_required_writes(clean_mcp, mcp_postgres) -> None:
    await _publish(mcp_postgres, SCOPE)
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "UPDATE mcp.capability_view_heads SET updated_by = updated_by "
            "WHERE workspace_id = :workspace_id",
            _params(SCOPE),
        )
        == 1
    )
    await _denied(mcp_postgres, SCOPE, "DELETE FROM mcp.capability_view_heads")
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "DELETE FROM mcp.workspace_binding_configs WHERE workspace_id = :workspace_id",
            _params(SCOPE),
        )
        == 1
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "INSERT INTO mcp.workspace_binding_configs (tenant_id, caller_id, workspace_id, "
            "binding_id, binding_revision, source_type) VALUES (:tenant_id, :caller_id, "
            ":workspace_id, 'binding-2', '1', 'upstream_server')",
            _params(SCOPE),
        )
        == 1
    )
    upsert = (
        "INSERT INTO mcp.workspace_view_configs (tenant_id, caller_id, workspace_id, "
        "exposure_config_revision, alias_config_revision) VALUES (:tenant_id, :caller_id, "
        ":workspace_id, 1, 2) ON CONFLICT (tenant_id, caller_id, workspace_id) DO UPDATE SET "
        "exposure_config_revision = EXCLUDED.exposure_config_revision, "
        "alias_config_revision = EXCLUDED.alias_config_revision"
    )
    assert await _run(mcp_postgres, SCOPE, upsert, _params(SCOPE)) == 1
    assert await _run(mcp_postgres, SCOPE, upsert, _params(SCOPE)) == 1
    insert_task = (
        "INSERT INTO mcp.refresh_tasks (tenant_id, caller_id, workspace_id, task_id, status, "
        "created_at, updated_at) VALUES (:tenant_id, :caller_id, :workspace_id, :task_id, "
        "'succeeded', now(), now())"
    )
    assert await _run(mcp_postgres, SCOPE, insert_task, _params(SCOPE, task_id="task-1")) == 1
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "UPDATE mcp.refresh_tasks SET status = 'failed' WHERE task_id = 'task-1'",
        )
        == 1
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "INSERT INTO mcp.refresh_requests (tenant_id, caller_id, workspace_id, "
            "idempotency_key, request_digest, task_id, created_at) VALUES "
            "(:tenant_id, :caller_id, :workspace_id, 'request-1', :request_digest, "
            "'task-1', now())",
            _params(SCOPE, request_digest=DIGEST),
        )
        == 1
    )
    await _denied(
        mcp_postgres,
        SCOPE,
        "UPDATE mcp.refresh_requests SET task_id = task_id WHERE idempotency_key = 'request-1'",
    )
    await _denied(
        mcp_postgres,
        SCOPE,
        "DELETE FROM mcp.refresh_requests WHERE idempotency_key = 'request-1'",
    )
    assert await _run(mcp_postgres, SCOPE, insert_task, _params(SCOPE, task_id="task-2")) == 1
    assert (
        await _run(mcp_postgres, SCOPE, "DELETE FROM mcp.refresh_tasks WHERE task_id = 'task-2'")
        == 1
    )


@pytest.mark.asyncio
async def test_runtime_role_cannot_update_or_delete_consumer_tables(
    clean_mcp, mcp_postgres
) -> None:
    insert_cursor = (
        "INSERT INTO mcp.capability_view_event_cursors (consumer_name, domain, tenant_id, "
        "caller_id, aggregate_id, last_applied_seq) VALUES (:consumer_name, 'mcp', :tenant_id, "
        ":caller_id, :workspace_id, 0)"
    )
    other = _params(WORKSPACE_TWO, consumer_name="c-other")
    assert await _run(mcp_postgres, WORKSPACE_TWO, insert_cursor, other) == 1
    async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
        visible = await session.scalar(
            text("SELECT count(*) FROM mcp.capability_view_event_cursors")
        )
    assert visible == 0
    with pytest.raises(DBAPIError) as caught:
        async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
            await session.execute(
                text(insert_cursor), _params(WORKSPACE_TWO, consumer_name="c-cross")
            )
    assert _sqlstate(caught.value) == "42501"
    assert (
        await _run(mcp_postgres, SCOPE, insert_cursor, _params(SCOPE, consumer_name="c-own")) == 1
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "UPDATE mcp.capability_view_event_cursors SET last_applied_seq = 1 "
            "WHERE consumer_name = 'c-own'",
        )
        == 1
    )
    await _denied(
        mcp_postgres,
        SCOPE,
        "UPDATE mcp.capability_view_event_cursors SET consumer_name = consumer_name "
        "WHERE consumer_name = 'c-own'",
    )
    gap_insert = (
        "INSERT INTO mcp.capability_view_event_gaps (consumer_name, domain, tenant_id, "
        "caller_id, aggregate_id, expected_seq, observed_seq, event_id, payload_hash) VALUES "
        "(:consumer_name, 'mcp', :tenant_id, :caller_id, :workspace_id, 1, 2, 'evt-1', "
        ":payload_hash)"
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            gap_insert,
            _params(SCOPE, consumer_name="c-gap", payload_hash=DIGEST),
        )
        == 1
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "UPDATE mcp.capability_view_event_gaps SET updated_at = now() "
            "WHERE consumer_name = 'c-gap'",
        )
        == 1
    )
    await _denied(
        mcp_postgres,
        SCOPE,
        "UPDATE mcp.capability_view_event_gaps SET consumer_name = consumer_name "
        "WHERE consumer_name = 'c-gap'",
    )
    assert (
        await _run(
            mcp_postgres,
            SCOPE,
            "DELETE FROM mcp.capability_view_event_gaps WHERE consumer_name = 'c-gap'",
        )
        == 1
    )
    for table in ("capability_view_event_inbox", "capability_view_event_conflicts"):
        await _denied(mcp_postgres, SCOPE, f"UPDATE mcp.{table} SET tenant_id = tenant_id")
        await _denied(mcp_postgres, SCOPE, f"DELETE FROM mcp.{table}")


def test_scope_key_is_a_stable_triple() -> None:
    scope = CallerScope(tenant_id="tenant-1", caller_id="caller-a", workspace_id="ws-1")
    assert scope.key == ("tenant-1", "caller-a", "ws-1")
