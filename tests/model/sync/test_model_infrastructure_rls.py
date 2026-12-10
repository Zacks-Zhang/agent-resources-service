"""基础设施门禁：迁移历史、FORCED RLS、最小权限、跨 caller 不可见与 JSON/状态形状约束。"""

from __future__ import annotations

from typing import Any, cast
from uuid import UUID

import pytest
from model.sync.infra_support import (
    CALLER_A,
    CALLER_B,
    DIGEST_A,
    NOW,
    in_progress,
    make_endpoint,
    make_invocation,
    make_model,
    make_publication,
)
from model.sync.runtime import ModelPostgres, caller_transaction
from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import DBAPIError

from ars.domains.model.domain.events import INVOCATION_STARTED, model_event
from ars.domains.model.infrastructure import PostgresModelUnitOfWork

pytestmark = pytest.mark.asyncio

CALLER_TABLES = {
    "models",
    "model_endpoints",
    "model_aliases",
    "route_revisions",
    "model_invocations",
    "model_idempotency",
    "model_events",
}
MIGRATION_FILE = "0001_model_registry.expand.sql"
CAPABILITIES = (
    '{"chat":true,"tools":false,"vision":false,"embedding":false,'
    '"rerank":false,"json_schema":false,"stream":false}'
)
COUNTS = ", ".join(
    f"(SELECT count(*) FROM model.{table}) AS {table}" for table in sorted(CALLER_TABLES)
)
SCOPED_COUNTS = ", ".join(
    f"(SELECT count(*) FROM model.{table} WHERE tenant_id = :tenant_id "
    f"AND caller_id = :caller_id) AS {table}"
    for table in sorted(CALLER_TABLES)
)
INSERT_MODEL = (
    "INSERT INTO model.models (tenant_id, caller_id, model_id, display_name, capabilities, "
    "max_context_tokens, max_output_tokens, created_at) VALUES ("
    ":tenant_id, :caller_id, :model_id, 'M', CAST(:caps AS jsonb), 1, 1, :now)"
)


async def _rows(postgres: ModelPostgres, statement: str) -> list[Any]:
    async with postgres.admin_engine.connect() as connection:
        return [tuple(row) for row in await connection.execute(text(statement))]


async def _seed(postgres: ModelPostgres) -> None:
    """以 app 角色在 CALLER_B 的事务内写入每个 caller 表各一行。"""

    async with postgres.admin_factory() as session:
        anchor = await session.scalar(text("SELECT clock_timestamp()"))
    async with PostgresModelUnitOfWork(postgres.app_factory)(CALLER_B) as tx:
        await tx.registry.insert_model(make_model())
        await tx.registry.insert_endpoint(make_endpoint())
        await tx.registry.publish_route(CALLER_B, make_publication())
        await tx.invocations.insert(make_invocation(UUID(int=1)))
        await tx.idempotency.put(CALLER_B, in_progress(now=anchor))
        await tx.events.append(
            model_event(CALLER_B, "alias:alias-1", INVOCATION_STARTED, {}, occurred_at=NOW)
        )


async def _counts(session, scope) -> dict[str, int]:
    rows = await session.execute(
        text(f"SELECT {SCOPED_COUNTS}"),
        {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id},
    )
    return dict(rows.mappings().one())


async def _insert_model(session, scope, model_id: str = "m") -> None:
    await session.execute(
        text(INSERT_MODEL),
        {
            "tenant_id": scope.tenant_id,
            "caller_id": scope.caller_id,
            "model_id": model_id,
            "caps": CAPABILITIES,
            "now": NOW,
        },
    )


async def test_migration_history_records_expand_phase(model_postgres: ModelPostgres) -> None:
    rows = await _rows(
        model_postgres, "SELECT phase, revision, file_name FROM model._ars_migration_history"
    )
    assert rows == [("expand", "1", MIGRATION_FILE)]


async def test_every_caller_table_enables_and_forces_rls(model_postgres: ModelPostgres) -> None:
    rows = await _rows(
        model_postgres,
        """
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'model' AND c.relkind = 'r'
          AND c.relname <> '_ars_migration_history'
        """,
    )
    flags = {name: (enabled, forced) for name, enabled, forced in rows}
    assert set(flags) == CALLER_TABLES
    assert all(value == (True, True) for value in flags.values())


async def test_runtime_role_has_least_privilege(model_postgres: ModelPostgres) -> None:
    roles = await _rows(
        model_postgres, "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'model_app'"
    )
    assert roles == [(False, False)]
    owners = await _rows(
        model_postgres, "SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'model'"
    )
    assert {owner for _, owner in owners} == {"model_migrator"}
    async with model_postgres.app_factory() as session:
        with pytest.raises(DBAPIError):
            await session.execute(text("SELECT * FROM model._ars_migration_history"))


async def test_app_role_without_caller_settings_sees_and_writes_nothing(
    clean_model: None, model_postgres: ModelPostgres
) -> None:
    await _seed(model_postgres)
    async with model_postgres.app_factory() as session:
        counts = dict((await session.execute(text(f"SELECT {COUNTS}"))).mappings().one())
        assert set(counts.values()) == {0}
        with pytest.raises(DBAPIError):
            await _insert_model(session, CALLER_A)


async def test_caller_a_cannot_see_caller_b_rows(
    clean_model: None, model_postgres: ModelPostgres
) -> None:
    await _seed(model_postgres)
    async with caller_transaction(model_postgres.app_factory, CALLER_A) as session:
        hidden = await _counts(session, CALLER_A)
    async with caller_transaction(model_postgres.app_factory, CALLER_B) as session:
        own = await _counts(session, CALLER_B)
    assert set(hidden.values()) == {0}
    assert set(own.values()) == {1}
    assert DIGEST_A.startswith("sha256:")


async def test_rls_rejects_cross_caller_writes_and_deletes(
    clean_model: None, model_postgres: ModelPostgres
) -> None:
    await _seed(model_postgres)
    async with caller_transaction(model_postgres.app_factory, CALLER_A) as session:
        with pytest.raises(DBAPIError):
            await _insert_model(session, CALLER_B)
    async with caller_transaction(model_postgres.app_factory, CALLER_A) as session:
        deleted = await session.execute(text("DELETE FROM model.models"))
    assert cast(CursorResult[Any], deleted).rowcount == 0
    assert await _rows(model_postgres, "SELECT count(*) FROM model.models") == [(1,)]


async def test_foreign_keys_require_the_same_caller(
    clean_model: None, model_postgres: ModelPostgres
) -> None:
    await _seed(model_postgres)
    async with caller_transaction(model_postgres.app_factory, CALLER_A) as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    "INSERT INTO model.model_endpoints (tenant_id, caller_id, endpoint_id, "
                    "model_id, provider_id, provider_model_id, base_url, secret_ref, "
                    "data_region, created_at) VALUES (:tenant_id, :caller_id, 'e', "
                    "'model-1', 'direct-model', 'up', 'https://up.example.test/v1', "
                    "'env:KEY', 'us', :now)"
                ),
                {
                    "tenant_id": CALLER_A.tenant_id,
                    "caller_id": CALLER_A.caller_id,
                    "now": NOW,
                },
            )
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    "INSERT INTO model.route_revisions (tenant_id, caller_id, alias, revision, "
                    "model_id, candidates, policy, published_at) VALUES (:tenant_id, :caller_id, "
                    "'alias-1', 2, 'model-1', CAST(:c AS jsonb), CAST(:p AS jsonb), :now)"
                ),
                {
                    "tenant_id": CALLER_A.tenant_id,
                    "caller_id": CALLER_A.caller_id,
                    "now": NOW,
                    "c": '[{"endpoint_id":"endpoint-1","weight":1}]',
                    "p": '{"allow_failover":false,"data_region":"us"}',
                },
            )


async def test_shape_constraints_reject_invalid_rows(
    clean_model: None, model_postgres: ModelPostgres
) -> None:
    await _seed(model_postgres)
    statements = (
        (
            "UPDATE model.models SET capabilities = CAST(:caps AS jsonb)",
            {"caps": '{"chat":true}'},
            "capabilities",
        ),
        (
            "UPDATE model.model_invocations SET completed_at = now(), latency_ms = 1",
            {},
            "model_invocations_terminal_shape",
        ),
        (
            "UPDATE model.model_idempotency SET state = 'completed', http_status = 200",
            {},
            "model_idempotency_state_shape",
        ),
    )
    for statement, parameters, constraint in statements:
        async with model_postgres.admin_engine.begin() as connection:
            with pytest.raises(DBAPIError, match=constraint):
                await connection.execute(text(statement), parameters)
    async with model_postgres.admin_engine.begin() as connection:
        with pytest.raises(DBAPIError, match="model_events"):
            await connection.execute(
                text(
                    "INSERT INTO model.model_events (domain, tenant_id, caller_id, aggregate_id, "
                    "aggregate_seq, event_id, event_type, occurred_at, schema_version, trace_id, "
                    "payload_json, payload_hash) VALUES ('memory', :t, :c, 'x', 1, 'e', 't', "
                    "now(), '1.0.0', :trace, '{}', :digest)"
                ),
                {
                    "t": CALLER_B.tenant_id,
                    "c": CALLER_B.caller_id,
                    "trace": "b" * 32,
                    "digest": "sha256:" + "d" * 64,
                },
            )
