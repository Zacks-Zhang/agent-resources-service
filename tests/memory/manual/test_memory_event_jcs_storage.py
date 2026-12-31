"""D05H-S07 门禁：memory_events payload source/JCS/hash 落库、数据库重算与 expand/contract 迁移。"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from memory.manual.runtime import DATABASE, LOCAL_PASSWORD, MemoryPostgres
from memory.manual.support import CALLER_A, MemoryStack, db, make_event, read_events
from sqlalchemy import text

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

REPOSITORY = Path(__file__).resolve().parents[3]
MIGRATION_DIRECTORY = REPOSITORY / "migrations" / "memory"
ONE_MIB = 1_048_576
TRACE_ID = "a" * 32
LEGACY_HASH = "sha256:" + "d" * 64


@dataclass(frozen=True)
class EventInput:
    event_id: str
    source: str
    jcs: bytes
    payload_hash: str
    aggregate_seq: int = 1


def _digest(payload_jcs: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload_jcs).hexdigest()


def _jcs_and_hash(value: Any) -> tuple[bytes, str]:
    jcs = canonical_bytes(value)
    return jcs, _digest(jcs)


@asynccontextmanager
async def _connection(
    postgres: MemoryPostgres, user: str, database: str = DATABASE
) -> AsyncGenerator[Any]:
    connection = await asyncpg.connect(
        f"postgresql://{user}:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{database}"
    )
    try:
        yield connection
    finally:
        await connection.close()


@asynccontextmanager
async def _caller_transaction(connection: Any) -> AsyncGenerator[None]:
    async with connection.transaction():
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", CALLER_A.tenant_id)
        await connection.execute("SELECT set_config('app.caller_id', $1, true)", CALLER_A.caller_id)
        yield


async def _insert_event(connection: Any, event: EventInput) -> None:
    await connection.execute(
        "INSERT INTO memory.memory_events (domain, tenant_id, caller_id, aggregate_id, "
        "aggregate_seq, event_id, event_type, occurred_at, schema_version, trace_id, "
        "payload_source, payload_jcs, payload_hash, published_at) "
        "VALUES ('memory', $1, $2, 'space-1', $3, $4, 'memory.space.created', now(), "
        "'1.0', $5, $6, $7, $8, NULL)",
        CALLER_A.tenant_id,
        CALLER_A.caller_id,
        event.aggregate_seq,
        event.event_id,
        TRACE_ID,
        event.source,
        event.jcs,
        event.payload_hash,
    )


async def _insert_legacy_event(connection: Any, event_id: str, aggregate_seq: int = 1) -> None:
    await connection.execute(
        "INSERT INTO memory.memory_events (domain, tenant_id, caller_id, aggregate_id, "
        "aggregate_seq, event_id, event_type, occurred_at, schema_version, trace_id, "
        "payload_json, payload_hash, published_at) "
        "VALUES ('memory', $1, $2, 'space-1', $3, $4, 'memory.space.created', now(), "
        "'1.0', $5, jsonb_build_object('space_id', 'legacy', 'z', 1, 'a', 2), $6, NULL)",
        CALLER_A.tenant_id,
        CALLER_A.caller_id,
        aggregate_seq,
        event_id,
        TRACE_ID,
        LEGACY_HASH,
    )


async def _insert_space(connection: Any, space_id: str) -> None:
    await connection.execute(
        "INSERT INTO memory.memory_spaces (tenant_id, caller_id, space_id, status, "
        "retention_days, revision, forgotten_at, created_at, updated_at) "
        "VALUES ($1, $2, $3, 'active', NULL, 1, NULL, now(), now())",
        CALLER_A.tenant_id,
        CALLER_A.caller_id,
        space_id,
    )


async def _event_counts(postgres: MemoryPostgres) -> tuple[int, int]:
    async with _connection(postgres, "ars_admin") as admin:
        events = await admin.fetchval("SELECT count(*) FROM memory.memory_events")
        spaces = await admin.fetchval("SELECT count(*) FROM memory.memory_spaces")
    return int(events), int(spaces)


def _run_runner(
    postgres: MemoryPostgres, database: str, phase: str, revision: str
) -> subprocess.CompletedProcess[str]:
    url = f"postgresql://memory_migrator:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{database}"
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "migrations._runner",
            "--domain",
            "memory",
            "--directory",
            str(MIGRATION_DIRECTORY),
            "--phase",
            phase,
            "--revision",
            revision,
            "--database-url",
            url,
        ],
        cwd=REPOSITORY,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


async def _create_isolated_database(postgres: MemoryPostgres) -> str:
    name = f"ars_memory_jcs_{uuid.uuid4().hex[:8]}"
    async with _connection(postgres, "ars_admin") as admin:
        await admin.execute(f"CREATE DATABASE {name}")
        await admin.execute(f"GRANT CONNECT ON DATABASE {name} TO memory_migrator, memory_app")
    async with _connection(postgres, "ars_admin", name) as owner:
        await owner.execute("CREATE SCHEMA memory AUTHORIZATION memory_migrator")
    return name


async def _drop_isolated_database(postgres: MemoryPostgres, name: str) -> None:
    async with _connection(postgres, "ars_admin") as admin:
        await admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = $1 AND pid <> pg_backend_pid()",
            name,
        )
        await admin.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


def _rejected_payload_cases() -> tuple[tuple[str, str, str, bytes, str], ...]:
    depth_65 = '{"v":' + "[" * 64 + "0" + "]" * 64 + "}"
    oversized = '{"m":"' + "x" * (ONE_MIB - 7) + '"}'
    fallback = b"{}"
    fallback_hash = _digest(fallback)
    cases: list[tuple[str, str, str, bytes, str]] = []
    for source, value in (("[]", []), ('"x"', "x"), ("123", 123), ("true", True), ("null", None)):
        jcs, payload_hash = _jcs_and_hash(value)
        message = "memory event payload must be a JSON object"
        cases.append(("22023", message, source, jcs, payload_hash))
    for source in ('{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"outer":{"a":1,"a":2}}'):
        cases.append(("22023", "duplicate object key", source, fallback, fallback_hash))
    for message, source in (
        ("lone high surrogate", '{"value":"\\ud800"}'),
        ("lone low surrogate", '{"value":"\\udc00"}'),
        ("lone high surrogate", '{"value":"\\ud83d"}'),
        ("unescaped control character in JSON string", '{"value":"\x01"}'),
        ("trailing content after JSON value", "{} {}"),
        ("invalid JSON value or number", '{"v":NaN}'),
    ):
        cases.append(("22023", message, source, fallback, fallback_hash))
    cases.append(("54000", "JCS nesting depth exceeds 64", depth_65, fallback, fallback_hash))
    cases.append(("54000", "JSON source exceeds 1 MiB", oversized, fallback, fallback_hash))
    return tuple(cases)


async def test_event_repository_persists_raw_source_jcs_and_db_recomputed_hash(
    stack: MemoryStack,
) -> None:
    payload = {"\uffff": 2, "😀": 1, "nested": {"b": [True, None], "a": "x\u0000y"}}
    draft = make_event(CALLER_A, "space-1", payload=payload)
    unit_of_work = PostgresMemoryUnitOfWork(db(stack).app_factory)
    async with unit_of_work(CALLER_A) as tx:
        assert await tx.events.append(draft) == 1
    async with db(stack).admin_engine.connect() as admin:
        row = (
            await admin.execute(
                text(
                    "SELECT payload_source, payload_jcs, payload_hash, payload_json "
                    "FROM memory.memory_events WHERE event_id = :event_id"
                ),
                {"event_id": draft.event_id},
            )
        ).one()
    source, jcs, stored_hash, legacy = str(row[0]), bytes(row[1]), str(row[2]), row[3]
    assert legacy is None
    assert source == json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    assert source != jcs.decode("utf-8")
    assert json.loads(source) == payload
    assert jcs == canonical_bytes(payload)
    assert stored_hash == _digest(jcs) == draft.payload_hash
    async with _connection(db(stack), "memory_migrator") as migrator:
        recomputed = await migrator.fetchval("SELECT memory.jcs_canonical($1::text)", source)
    assert bytes(recomputed) == jcs
    events = await read_events(db(stack))
    assert len(events) == 1
    assert events[0]["payload"] == payload
    assert events[0]["payload_source"] == source
    assert events[0]["payload_jcs"] == jcs
    assert events[0]["payload_hash"] == stored_hash


async def test_direct_sql_accepts_noncanonical_source_when_db_recomputes_exact_jcs_and_hash(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    sources = (
        ' { "b" : 1, "a" : [ true, null ] } ',
        r'{"a":"\u0000","b":"\ud83d\ude00","c":"\\u0000"}',
    )
    values = ({"a": [True, None], "b": 1}, {"a": "\x00", "b": "😀", "c": "\\u0000"})
    expected: list[tuple[str, str, bytes, str, None]] = []
    async with _connection(memory_postgres, "memory_app") as connection:
        for index, (source, value) in enumerate(zip(sources, values, strict=True), start=1):
            jcs, payload_hash = _jcs_and_hash(value)
            assert source != jcs.decode("utf-8")
            expected.append((f"direct-{index}", source, jcs, payload_hash, None))
            async with _caller_transaction(connection):
                await _insert_event(
                    connection, EventInput(f"direct-{index}", source, jcs, payload_hash, index)
                )
    async with memory_postgres.admin_engine.connect() as admin:
        rows = (
            await admin.execute(
                text(
                    "SELECT event_id, payload_source, payload_jcs, payload_hash, payload_json "
                    "FROM memory.memory_events ORDER BY event_id"
                )
            )
        ).all()
    assert [(row[0], row[1], bytes(row[2]), row[3], row[4]) for row in rows] == expected


async def test_event_trigger_rejects_crossed_source_jcs_or_hash_and_rolls_back_whole_transaction(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    jcs_a, hash_a = _jcs_and_hash({"a": 1})
    jcs_b, hash_b = _jcs_and_hash({"b": 2})
    jcs_c, hash_c = _jcs_and_hash({"c": 3})
    crossed = (
        (
            "payload_jcs is not the database-computed canonical payload",
            EventInput("crossed-1", '{"a":1}', jcs_b, hash_b),
        ),
        (
            "payload_hash does not match the canonical payload",
            EventInput("crossed-2", '{"a":1}', jcs_a, hash_b),
        ),
        (
            "payload_jcs is not the database-computed canonical payload",
            EventInput("crossed-3", '{"a":1}', jcs_c, hash_c),
        ),
    )
    async with _connection(memory_postgres, "memory_app") as connection:
        for message, event in crossed:
            with pytest.raises(asyncpg.PostgresError) as error:
                async with _caller_transaction(connection):
                    await _insert_space(connection, "space-rollback")
                    await _insert_event(connection, event)
            assert getattr(error.value, "sqlstate", None) == "22023"
            assert message in str(error.value)
            assert await _event_counts(memory_postgres) == (0, 0)
        async with _caller_transaction(connection):
            await _insert_space(connection, "space-rollback")
            await _insert_event(connection, EventInput("accepted", '{"a":1}', jcs_a, hash_a))
    assert await _event_counts(memory_postgres) == (1, 1)


async def test_event_trigger_rejects_nonobject_duplicate_keys_lone_surrogates_and_oversize_payload(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    async with _connection(memory_postgres, "memory_app") as connection:
        for index, (sqlstate, message, source, jcs, payload_hash) in enumerate(
            _rejected_payload_cases(), start=1
        ):
            event = EventInput(f"rejected-{index}", source, jcs, payload_hash)
            with pytest.raises(asyncpg.PostgresError) as error:
                async with _caller_transaction(connection):
                    await _insert_event(connection, event)
            assert getattr(error.value, "sqlstate", None) == sqlstate, message
            assert message in str(error.value)
        assert await _event_counts(memory_postgres) == (0, 0)
        for statement in (
            "SELECT memory.jcs_canonical('{}')",
            "SELECT (memory.jcs_parse_json_document('{}')).kind",
        ):
            with pytest.raises(asyncpg.PostgresError) as error:
                await connection.fetchval(statement)
            assert getattr(error.value, "sqlstate", None) == "42501", statement


async def _assert_legacy_row_preserved(postgres: MemoryPostgres, database: str) -> None:
    async with _connection(postgres, "ars_admin", database) as admin:
        legacy = await admin.fetchrow(
            "SELECT payload_json::text AS payload_json, payload_source, payload_jcs, "
            "payload_hash FROM memory.memory_events WHERE event_id = 'legacy-1'"
        )
        assert legacy is not None
        assert json.loads(legacy["payload_json"]) == {"space_id": "legacy", "a": 2, "z": 1}
        assert (legacy["payload_source"], legacy["payload_jcs"]) == (None, None)
        assert legacy["payload_hash"] == LEGACY_HASH
        history = await admin.fetchval(
            "SELECT count(*) FROM memory._ars_migration_history "
            "WHERE phase = 'expand' AND revision = '7'"
        )
        assert history == 1


async def _assert_post_expand_event_writes(postgres: MemoryPostgres, database: str) -> None:
    async with _connection(postgres, "memory_app", database) as app:
        with pytest.raises(asyncpg.PostgresError) as error:
            async with _caller_transaction(app):
                await _insert_legacy_event(app, "legacy-2", 2)
        assert getattr(error.value, "sqlstate", None) == "22023"
        assert "requires payload_source and payload_jcs" in str(error.value)
        jcs, payload_hash = _jcs_and_hash({"space_id": "space-1"})
        async with _caller_transaction(app):
            await _insert_event(
                app, EventInput("new-1", '{"space_id":"space-1"}', jcs, payload_hash, 2)
            )
    async with _connection(postgres, "ars_admin", database) as admin:
        new_row = await admin.fetchrow(
            "SELECT payload_json, payload_source, payload_jcs, payload_hash "
            "FROM memory.memory_events WHERE event_id = 'new-1'"
        )
    assert new_row is not None
    assert new_row["payload_json"] is None
    assert new_row["payload_source"] == '{"space_id":"space-1"}'
    assert bytes(new_row["payload_jcs"]) == jcs
    assert new_row["payload_hash"] == payload_hash


async def test_expand_does_not_guess_legacy_jsonb_source(
    memory_postgres: MemoryPostgres,
) -> None:
    database = await _create_isolated_database(memory_postgres)
    try:
        expand6 = _run_runner(memory_postgres, database, "expand", "6")
        assert expand6.returncode == 0, expand6.stderr
        async with (
            _connection(memory_postgres, "memory_app", database) as app,
            _caller_transaction(app),
        ):
            await _insert_legacy_event(app, "legacy-1", 1)
        expand7 = _run_runner(memory_postgres, database, "expand", "7")
        assert expand7.returncode == 0, expand7.stderr
        assert "memory: expand revision 7 applied" in expand7.stdout.splitlines()
        rerun = _run_runner(memory_postgres, database, "expand", "7")
        assert rerun.returncode == 0, rerun.stderr
        assert "memory: expand revision 7 already applied" in rerun.stdout.splitlines()
        await _assert_legacy_row_preserved(memory_postgres, database)
        await _assert_post_expand_event_writes(memory_postgres, database)
    finally:
        await _drop_isolated_database(memory_postgres, database)


async def _reconcile_legacy_event(
    postgres: MemoryPostgres, database: str, source: str, jcs: bytes, payload_hash: str
) -> None:
    async with _connection(postgres, "memory_migrator", database) as migrator:
        recomputed = await migrator.fetchval("SELECT memory.jcs_canonical($1::text)", source)
        assert bytes(recomputed) == jcs
        async with _caller_transaction(migrator):
            await migrator.execute(
                "ALTER TABLE memory.memory_events DISABLE TRIGGER memory_events_immutable"
            )
            await migrator.execute(
                "UPDATE memory.memory_events SET payload_source = $1, payload_jcs = $2, "
                "payload_hash = $3 WHERE tenant_id = $4 AND caller_id = $5 "
                "AND event_id = 'legacy-1'",
                source,
                jcs,
                payload_hash,
                CALLER_A.tenant_id,
                CALLER_A.caller_id,
            )
            await migrator.execute(
                "ALTER TABLE memory.memory_events ENABLE TRIGGER memory_events_immutable"
            )


async def _assert_contract_applied(
    postgres: MemoryPostgres, database: str, source: str, jcs: bytes, payload_hash: str
) -> None:
    expected_checksum = hashlib.sha256(
        (MIGRATION_DIRECTORY / "0007_memory_event_jcs.contract.sql").read_bytes()
    ).hexdigest()
    async with _connection(postgres, "ars_admin", database) as admin:
        history = await admin.fetch(
            "SELECT phase, revision, checksum, file_name FROM memory._ars_migration_history "
            "WHERE phase = 'contract'"
        )
        assert [tuple(row) for row in history] == [
            ("contract", "7", expected_checksum, "0007_memory_event_jcs.contract.sql")
        ]
        columns = await admin.fetch(
            "SELECT column_name, is_nullable FROM information_schema.columns "
            "WHERE table_schema = 'memory' AND table_name = 'memory_events'"
        )
        nullability = {row["column_name"]: row["is_nullable"] for row in columns}
        assert nullability["payload_source"] == "NO"
        assert nullability["payload_jcs"] == "NO"
        assert "payload_json" not in nullability
        forced = await admin.fetchval(
            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
            "WHERE oid = 'memory.memory_events'::regclass"
        )
        assert forced is True
        reconciled = await admin.fetchrow(
            "SELECT payload_source, payload_jcs, payload_hash "
            "FROM memory.memory_events WHERE event_id = 'legacy-1'"
        )
    assert reconciled is not None
    assert (
        reconciled["payload_source"],
        bytes(reconciled["payload_jcs"]),
        reconciled["payload_hash"],
    ) == (source, jcs, payload_hash)


async def _assert_post_contract_writes(postgres: MemoryPostgres, database: str) -> None:
    jcs, payload_hash = _jcs_and_hash({"space_id": "post"})
    async with _connection(postgres, "memory_app", database) as app:
        async with _caller_transaction(app):
            await _insert_event(
                app, EventInput("post-contract-1", '{"space_id":"post"}', jcs, payload_hash, 2)
            )
        with pytest.raises(asyncpg.PostgresError) as error:
            async with _caller_transaction(app):
                await app.execute(
                    "INSERT INTO memory.memory_events (domain, tenant_id, caller_id, "
                    "aggregate_id, aggregate_seq, event_id, event_type, occurred_at, "
                    "schema_version, trace_id, payload_json, payload_hash, published_at) "
                    "VALUES ('memory', $1, $2, 'space-1', 3, 'legacy-column', "
                    "'memory.space.created', now(), '1.0', $3, '{}'::jsonb, $4, NULL)",
                    CALLER_A.tenant_id,
                    CALLER_A.caller_id,
                    TRACE_ID,
                    _digest(b"{}"),
                )
        assert getattr(error.value, "sqlstate", None) == "42703"


async def test_contract_fails_while_legacy_rows_remain_and_succeeds_after_explicit_reconciliation(
    memory_postgres: MemoryPostgres,
) -> None:
    database = await _create_isolated_database(memory_postgres)
    try:
        assert _run_runner(memory_postgres, database, "expand", "6").returncode == 0
        async with (
            _connection(memory_postgres, "memory_app", database) as app,
            _caller_transaction(app),
        ):
            await _insert_legacy_event(app, "legacy-1", 1)
        assert _run_runner(memory_postgres, database, "expand", "7").returncode == 0
        failed = _run_runner(memory_postgres, database, "contract", "7")
        assert failed.returncode == 1
        assert "unreconciled legacy rows" in failed.stderr
        async with _connection(memory_postgres, "ars_admin", database) as admin:
            contract_rows = await admin.fetchval(
                "SELECT count(*) FROM memory._ars_migration_history WHERE phase = 'contract'"
            )
            unreconciled = await admin.fetchrow(
                "SELECT payload_source, payload_jcs FROM memory.memory_events "
                "WHERE event_id = 'legacy-1'"
            )
            forced = await admin.fetchval(
                "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
                "WHERE oid = 'memory.memory_events'::regclass"
            )
        assert contract_rows == 0
        assert unreconciled is not None
        assert (unreconciled["payload_source"], unreconciled["payload_jcs"]) == (None, None)
        assert forced is True
        source = '{"b":2,"a":1}'
        jcs, payload_hash = _jcs_and_hash({"a": 1, "b": 2})
        await _reconcile_legacy_event(memory_postgres, database, source, jcs, payload_hash)
        applied = _run_runner(memory_postgres, database, "contract", "7")
        assert applied.returncode == 0, applied.stderr
        assert applied.stdout.strip() == "memory: contract revision 7 applied"
        rerun = _run_runner(memory_postgres, database, "contract", "7")
        assert rerun.returncode == 0, rerun.stderr
        assert rerun.stdout.strip() == "memory: contract revision 7 already applied"
        await _assert_contract_applied(memory_postgres, database, source, jcs, payload_hash)
        await _assert_post_contract_writes(memory_postgres, database)
    finally:
        await _drop_isolated_database(memory_postgres, database)


async def test_event_writer_trigger_is_security_definer_and_revoked_from_runtime(
    memory_postgres: MemoryPostgres,
) -> None:
    async with _connection(memory_postgres, "ars_admin") as admin:
        function = await admin.fetchrow(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner) AS owner, p.proconfig, "
            "has_function_privilege('memory_app', p.oid, 'EXECUTE') AS app_execute, "
            "has_function_privilege('memory_migrator', p.oid, 'EXECUTE') AS owner_execute "
            "FROM pg_proc p WHERE p.pronamespace = 'memory'::regnamespace "
            "AND p.proname = 'verify_memory_event_payload' "
            "AND pg_get_function_identity_arguments(p.oid) = ''"
        )
        assert function is not None
        assert function["prosecdef"] is True
        assert function["owner"] == "memory_migrator"
        assert list(function["proconfig"] or []) == ['search_path=""']
        assert function["app_execute"] is False
        assert function["owner_execute"] is True
        triggers = await admin.fetch(
            "SELECT tgname, tgisinternal, pg_get_triggerdef(oid) AS definition "
            "FROM pg_trigger WHERE tgrelid = 'memory.memory_events'::regclass "
            "AND NOT tgisinternal ORDER BY tgname"
        )
        assert [(row["tgname"], row["tgisinternal"]) for row in triggers] == [
            ("memory_events_immutable", False),
            ("memory_events_payload_verified", False),
        ]
        definitions = {row["tgname"]: row["definition"] for row in triggers}
        assert definitions["memory_events_payload_verified"] == (
            "CREATE TRIGGER memory_events_payload_verified BEFORE INSERT ON "
            "memory.memory_events FOR EACH ROW EXECUTE FUNCTION "
            "memory.verify_memory_event_payload()"
        )
        assert definitions["memory_events_immutable"] == (
            "CREATE TRIGGER memory_events_immutable BEFORE DELETE OR UPDATE ON "
            "memory.memory_events FOR EACH ROW EXECUTE FUNCTION memory.reject_event_mutation()"
        )
        for column in ("payload_source", "payload_jcs", "payload_hash"):
            insertable = await admin.fetchval(
                "SELECT has_column_privilege('memory_app', 'memory.memory_events', "
                f"'{column}', 'INSERT')"
            )
            updatable = await admin.fetchval(
                "SELECT has_column_privilege('memory_app', 'memory.memory_events', "
                f"'{column}', 'UPDATE')"
            )
            assert insertable is True, column
            assert updatable is False, column
        assert (
            await admin.fetchval(
                "SELECT has_table_privilege('memory_app', 'memory.memory_events', 'UPDATE')"
            )
            is False
        )
    async with _connection(memory_postgres, "memory_app") as app:
        for statement in (
            "SELECT memory.jcs_canonical('{}')",
            "SELECT (memory.jcs_parse_json_document('{}')).kind",
        ):
            with pytest.raises(asyncpg.PostgresError) as error:
                await app.fetchval(statement)
            assert getattr(error.value, "sqlstate", None) == "42501", statement
