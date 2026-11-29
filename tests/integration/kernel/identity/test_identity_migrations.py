from __future__ import annotations

import pytest
from integration.kernel.identity.runtime import IdentityPostgres
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

IDENTITY_TABLES = {
    "caller_clients",
    "caller_actor_issuer_scopes",
    "caller_actor_signing_keys",
    "caller_actor_sessions",
    "caller_delegations",
    "caller_task_authorization_fences",
    "caller_revocations",
    "identity_security_audit",
}
APPLICATION_FUNCTIONS = {
    "register_client",
    "register_issuer_scope",
    "rotate_issuer_scope",
    "register_signing_key",
    "retire_signing_key",
    "register_session",
    "rotate_session",
    "register_delegation",
    "rotate_delegation_key",
    "revoke_identity_fact",
    "get_current_snapshot",
}


def test_fresh_migration_and_noop_replay(identity_postgres: IdentityPostgres) -> None:
    replay = identity_postgres.apply_migrations()

    assert replay.returncode == 0, replay.stderr
    assert "already applied" in replay.stdout


@pytest.mark.asyncio
async def test_identity_has_independent_history_and_objects(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        history = await connection.execute(
            text(
                "SELECT phase, revision, file_name, checksum <> '' "
                "FROM identity._ars_migration_history ORDER BY phase, revision"
            )
        )
        tables = await connection.execute(
            text(
                "SELECT relname FROM pg_class "
                "WHERE relnamespace = 'identity'::regnamespace AND relkind = 'r' "
                "AND relname <> '_ars_migration_history' ORDER BY relname"
            )
        )
        other_history = await connection.scalar(
            text("SELECT to_regclass('kernel_tasks._ars_migration_history')")
        )
    assert history.all() == [("expand", "1", "0001_identity_primary.expand.sql", True)]
    assert {row[0] for row in tables} == IDENTITY_TABLES
    assert other_history is None


@pytest.mark.asyncio
async def test_runtime_role_cannot_own_or_inherit_identity_objects(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        role = await connection.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolinherit, rolcreatedb, rolcreaterole "
                "FROM pg_roles WHERE rolname = 'identity_app'"
            )
        )
        memberships = await connection.execute(
            text(
                "SELECT roleid::regrole::text FROM pg_auth_members "
                "WHERE member = 'identity_app'::regrole"
            )
        )
        table_owners = await connection.execute(
            text(
                "SELECT relname, pg_get_userbyid(relowner) "
                "FROM pg_class WHERE relnamespace = 'identity'::regnamespace AND relkind = 'r'"
            )
        )
    assert role.one() == (False, False, False, False, False)
    assert memberships.all() == []
    assert {owner for _, owner in table_owners if _ != "_ars_migration_history"} == {
        "identity_migrator"
    }


@pytest.mark.asyncio
async def test_all_identity_tables_force_rls_and_use_c_collation(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        security = await connection.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
                "count(p.oid) AS policy_count "
                "FROM pg_class c LEFT JOIN pg_policy p ON p.polrelid = c.oid "
                "WHERE c.relnamespace = 'identity'::regnamespace AND c.relkind = 'r' "
                "AND c.relname <> '_ars_migration_history' "
                "GROUP BY c.relname, c.relrowsecurity, c.relforcerowsecurity"
            )
        )
        wrong_collation = await connection.execute(
            text(
                "SELECT c.relname, a.attname, a.attcollation::regcollation::text "
                "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
                "JOIN pg_type t ON t.oid = a.atttypid "
                "WHERE c.relnamespace = 'identity'::regnamespace AND c.relkind = 'r' "
                "AND c.relname <> '_ars_migration_history' "
                "AND a.attnum > 0 AND NOT a.attisdropped AND t.typcollation <> 0 "
                """AND a.attcollation <> '"C"'::regcollation"""
            )
        )
    rows = security.all()
    assert {row[0] for row in rows} == IDENTITY_TABLES
    assert all(row[1:] == (True, True, 1) for row in rows)
    assert wrong_collation.all() == []


@pytest.mark.asyncio
async def test_session_rotation_revocations_have_explicit_coordinates(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        columns = await connection.execute(
            text(
                "SELECT column_name, data_type, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = 'identity' AND table_name = 'caller_revocations' "
                "AND column_name IN ('session_id', 'session_epoch') "
                "ORDER BY column_name"
            )
        )
        indexes = await connection.execute(
            text(
                "SELECT indexname, indexdef FROM pg_indexes "
                "WHERE schemaname = 'identity' AND tablename = 'caller_revocations' "
                "AND indexname IN ("
                "'caller_revocations_non_rotation_unique', "
                "'caller_revocations_rotation_unique') ORDER BY indexname"
            )
        )
    assert columns.all() == [
        ("session_epoch", "text", "YES"),
        ("session_id", "text", "YES"),
    ]
    index_rows = indexes.all()
    assert [row[0] for row in index_rows] == [
        "caller_revocations_non_rotation_unique",
        "caller_revocations_rotation_unique",
    ]
    assert all("WHERE" in row[1] for row in index_rows)


@pytest.mark.asyncio
async def test_operation_audit_change_digest_is_required(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        column = await connection.execute(
            text(
                "SELECT data_type, is_nullable FROM information_schema.columns "
                "WHERE table_schema = 'identity' "
                "AND table_name = 'identity_security_audit' "
                "AND column_name = 'change_digest'"
            )
        )
        constraint = await connection.scalar(
            text(
                "SELECT pg_get_constraintdef(constraint_row.oid) "
                "FROM pg_constraint constraint_row "
                "JOIN pg_class table_row ON table_row.oid = constraint_row.conrelid "
                "WHERE table_row.relnamespace = 'identity'::regnamespace "
                "AND table_row.relname = 'identity_security_audit' "
                "AND pg_get_constraintdef(constraint_row.oid) "
                "LIKE '%identity.is_digest(change_digest)%'"
            )
        )
    assert column.one() == ("text", "NO")
    assert isinstance(constraint, str) and "change_digest" in constraint


@pytest.mark.asyncio
async def test_application_role_has_only_minimal_function_access(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        table_privileges = await connection.execute(
            text(
                "SELECT c.relname, "
                "has_table_privilege('identity_app', c.oid, 'SELECT,INSERT,UPDATE,DELETE') "
                "FROM pg_class c WHERE c.relnamespace = 'identity'::regnamespace "
                "AND c.relkind = 'r' ORDER BY c.relname"
            )
        )
        functions = await connection.execute(
            text(
                "SELECT p.proname, p.prosecdef, p.proconfig, "
                "has_function_privilege('identity_app', p.oid, 'EXECUTE') "
                "FROM pg_proc p WHERE p.pronamespace = 'identity'::regnamespace "
                "ORDER BY p.proname"
            )
        )
        schema_usage = await connection.scalar(
            text("SELECT has_schema_privilege('identity_app', 'identity', 'USAGE')")
        )
        history_access = await connection.scalar(
            text(
                "SELECT has_table_privilege("
                "'identity_app', 'identity._ars_migration_history', "
                "'SELECT,INSERT,UPDATE,DELETE')"
            )
        )
    assert all(not privileged for _, privileged in table_privileges)
    assert schema_usage is True
    assert history_access is False
    by_name = {
        name: (security_definer, config, executable)
        for name, security_definer, config, executable in functions
    }
    assert {name for name, row in by_name.items() if row[2]} == APPLICATION_FUNCTIONS
    for name in APPLICATION_FUNCTIONS:
        security_definer, config, _ = by_name[name]
        assert security_definer is True
        assert any(item.startswith("search_path=") for item in config)
    for name in set(by_name) - APPLICATION_FUNCTIONS:
        security_definer, config, executable = by_name[name]
        assert executable is False
        assert any(item.startswith("search_path=") for item in config)
        if name not in {"assert_scope"}:
            assert security_definer is False


@pytest.mark.asyncio
async def test_schema_has_no_raw_token_or_private_key_columns(
    administrator_engine: AsyncEngine,
) -> None:
    async with administrator_engine.connect() as connection:
        columns = await connection.execute(
            text(
                "SELECT table_name, column_name, data_type "
                "FROM information_schema.columns WHERE table_schema = 'identity' "
                "ORDER BY table_name, ordinal_position"
            )
        )
    forbidden_fragments = ("token", "jws", "jwt", "assertion", "private", "secret", "cookie")
    for table_name, column_name, _ in columns:
        if table_name == "_ars_migration_history":
            continue
        assert not any(fragment in column_name.lower() for fragment in forbidden_fragments), (
            table_name,
            column_name,
        )
