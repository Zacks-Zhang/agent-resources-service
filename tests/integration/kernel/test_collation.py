from __future__ import annotations

import asyncio
from uuid import uuid4

import pytest
from integration.kernel.kernel_steps import task_command
from integration.kernel.runtime import CallerScope, KernelPostgres, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.tasks import TaskRepository

COLLATION = "kernel_test_nondet"
TASK_TEXT_COLUMN_COUNT = 42
STRIP_CODEPOINTS = (
    *range(0x09, 0x0E),
    *range(0x1C, 0x20),
    0x20,
    0x85,
    0xA0,
    0x1680,
    *range(0x2000, 0x200B),
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
)


@pytest.fixture(scope="session")
def nondeterministic_collation(kernel_postgres: KernelPostgres) -> str:
    async def create() -> None:
        engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
        try:
            async with engine.begin() as connection:
                await connection.execute(
                    text(
                        f"CREATE COLLATION {COLLATION} "
                        "(provider = icu, locale = 'und-u-ks-level1', deterministic = false)"
                    )
                )
        finally:
            await engine.dispose()

    asyncio.run(create())
    return COLLATION


@pytest.mark.asyncio
async def test_all_tasks_text_columns_use_c_collation(kernel_postgres: KernelPostgres) -> None:
    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text(
                    "SELECT table_name, column_name, collation_name "
                    "FROM information_schema.columns "
                    "WHERE table_schema = 'kernel_tasks' AND data_type = 'text' "
                    "AND table_name IN "
                    "('tasks', 'task_idempotency', 'task_attempts', '_ars_migration_history')"
                )
            )
            columns = result.all()
            deterministic = await connection.scalar(
                text(
                    "SELECT collisdeterministic FROM pg_collation "
                    "WHERE collname = 'C' AND collnamespace = 'pg_catalog'::regnamespace"
                )
            )
            functions = await connection.execute(
                text(
                    "SELECT proname, provolatile::text FROM pg_proc "
                    "WHERE pronamespace = 'kernel_tasks'::regnamespace "
                    "AND proname IN ('is_valid_result_ref', 'is_valid_lease_owner') "
                    "ORDER BY proname"
                )
            )
            assert functions.all() == [
                ("is_valid_lease_owner", "i"),
                ("is_valid_result_ref", "i"),
            ]
    finally:
        await engine.dispose()
    assert len(columns) == TASK_TEXT_COLUMN_COUNT
    assert {column[2] for column in columns} == {"C"}
    assert deterministic is True


@pytest.mark.asyncio
async def test_unscoped_function_expressions_pin_c_and_nondet_is_real(
    kernel_postgres: KernelPostgres, nondeterministic_collation: str
) -> None:
    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text(
                    "SELECT proname, pg_get_functiondef(oid) FROM pg_proc "
                    "WHERE pronamespace = 'kernel_tasks'::regnamespace AND proname IN "
                    "('is_valid_result_ref', 'is_valid_lease_owner', 'assert_scope')"
                )
            )
            definitions = dict(result.all())
            nondet = await connection.scalar(
                text(
                    "SELECT collisdeterministic FROM pg_collation "
                    "WHERE collname = :collation AND collnamespace = 'public'::regnamespace"
                ),
                {"collation": nondeterministic_collation},
            )
            nondet_equal = await connection.scalar(
                text(f"SELECT CAST('Model' AS text) COLLATE {COLLATION} = 'model'")
            )
            c_equal = await connection.scalar(
                text("SELECT CAST('Model' AS text) COLLATE \"C\" = 'model'")
            )
    finally:
        await engine.dispose()
    assert set(definitions) == {"is_valid_result_ref", "is_valid_lease_owner", "assert_scope"}
    assert all('COLLATE "C"' in definition for definition in definitions.values())
    assert nondet is False
    assert nondet_equal is True
    assert c_equal is False

    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        with pytest.raises(DBAPIError) as error_info:
            async with engine.begin() as connection:
                await connection.execute(
                    text(f"SELECT CAST('Z' AS text) COLLATE {COLLATION} ~ '^[A-Za-z]+'")
                )
        assert getattr(error_info.value.orig, "sqlstate", None) == "0A000"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_helpers_have_identical_default_and_nondet_boundaries(
    kernel_postgres: KernelPostgres, nondeterministic_collation: str
) -> None:
    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            for function, limit in (("is_valid_result_ref", 1024), ("is_valid_lease_owner", 255)):
                for codepoint in STRIP_CODEPOINTS:
                    value = chr(codepoint) + "x"
                    default = await connection.scalar(
                        text(f"SELECT kernel_tasks.{function}(:value)"), {"value": value}
                    )
                    nondet = await connection.scalar(
                        text(
                            f"SELECT kernel_tasks.{function}("
                            f"CAST(:value AS text) COLLATE {COLLATION})"
                        ),
                        {"value": value},
                    )
                    assert default is nondet is False, (function, hex(codepoint))
                for value, expected in (("x" * limit, True), ("x" * (limit + 1), False)):
                    default = await connection.scalar(
                        text(f"SELECT kernel_tasks.{function}(:value)"), {"value": value}
                    )
                    nondet = await connection.scalar(
                        text(
                            f"SELECT kernel_tasks.{function}("
                            f"CAST(:value AS text) COLLATE {COLLATION})"
                        ),
                        {"value": value},
                    )
                    assert default is nondet is expected
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_nondet_inputs_cannot_bypass_domain_regex_or_scope(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    nondeterministic_collation: str,
) -> None:
    assert nondeterministic_collation == COLLATION
    command = task_command(caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        task = await TaskRepository(session).create(command)

    invalid = command.__dict__ | {
        "domain": "Model",
        "task_id": uuid4(),
        "idempotency_key": "nondet-domain",
    }
    with pytest.raises(DBAPIError) as domain_error:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(
                text(
                    "SELECT * FROM kernel_tasks.create_task("
                    ":tenant_id, :caller_id, :task_id, :credential_id, :authz_context_hash, "
                    ":owner_digest, "
                    f"CAST(:domain AS text) COLLATE {COLLATION}, "
                    ":operation, :idempotency_key, :request_hash, :deadline_at)"
                ),
                invalid,
            )
    assert getattr(domain_error.value.orig, "sqlstate", None) == "23514"

    with pytest.raises(DBAPIError) as scope_error:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.execute(
                text(
                    "SELECT * FROM kernel_tasks.acquire_task("
                    f"CAST(:tenant_id AS text) COLLATE {COLLATION}, "
                    ":caller_id, :task_id, 'worker', 30)"
                ),
                {
                    "tenant_id": caller_scope.tenant_id.upper(),
                    "caller_id": caller_scope.caller_id,
                    "task_id": task.task_id,
                },
            )
    assert getattr(scope_error.value.orig, "sqlstate", None) == "T0007"
    async with caller_transaction(session_factory, caller_scope) as session:
        assert await TaskRepository(session).get(task.key) == task

    valid = command.__dict__ | {"task_id": uuid4(), "idempotency_key": "nondet-valid"}
    async with caller_transaction(session_factory, caller_scope) as session:
        await session.execute(
            text(
                "SELECT * FROM kernel_tasks.create_task("
                ":tenant_id, :caller_id, :task_id, :credential_id, "
                f"CAST(:authz_context_hash AS text) COLLATE {COLLATION}, "
                f"CAST(:owner_digest AS text) COLLATE {COLLATION}, "
                f"CAST(:domain AS text) COLLATE {COLLATION}, "
                ":operation, :idempotency_key, "
                f"CAST(:request_hash AS text) COLLATE {COLLATION}, :deadline_at)"
            ),
            valid,
        )
        created = await session.scalar(
            text("SELECT domain FROM kernel_tasks.tasks WHERE task_id = :task_id"),
            {"task_id": valid["task_id"]},
        )
        assert created == "model"
