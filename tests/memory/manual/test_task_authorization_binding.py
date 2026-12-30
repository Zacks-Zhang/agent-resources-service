from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
from typing import Any, cast
from uuid import uuid4

import pytest
from memory.manual.runtime import caller_transaction
from memory.manual.support import (
    CALLER_A,
    CALLER_B,
    NOW,
    MemoryStack,
    actor_principal,
    app_count,
    caller_only_principal,
    count_rows,
    credential_digest,
    db,
    make_identity,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.identity import actor_context_digest, task_owner_identity_digest
from ars.domains.memory.domain.enums import TaskStatus
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.task_authorization import (
    TaskAuthorizationBinding,
    TaskAuthorizationBindingCorrupt,
    TaskAuthorizationBindingInvalid,
    TaskAuthorizationBindingMissing,
)
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.domains.memory.infrastructure.task_authorizations import (
    PostgresTaskAuthorizationRepository,
)
from ars.domains.memory.infrastructure.tasks import PostgresTaskRepository

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
TABLE = "memory_task_authorization_bindings"
TRIGGER = "memory_task_authorization_bindings_immutable"
DELETE_TASK = text("DELETE FROM memory.memory_tasks WHERE task_id=:task_id")

# fmt: off

def _uow(stack: MemoryStack) -> PostgresMemoryUnitOfWork:
    return PostgresMemoryUnitOfWork(db(stack).app_factory)

async def _space(stack: MemoryStack, principal: Any, space_id: str = SPACE) -> None:
    await stack.services.spaces.create(principal, space_id=space_id,
        retention_days=None, idempotency_key=f"space-{space_id}")

async def _task(stack: MemoryStack, principal: Any, kind: str, *, space_id: str = SPACE) -> Any:
    if kind == "forget":
        accepted = await stack.services.consolidation.forget(principal, space_id=space_id,
            reason="cleanup", idempotency_key="forget-1")
    else:
        accepted = await stack.services.consolidation.export(principal, space_id=space_id,
            max_items=10, idempotency_key="export-1")
    return accepted.task

async def _setup(stack: MemoryStack, kind: str = "forget", actor: Any = None,
        caller: CallerScope = CALLER_A) -> Any:
    principal = actor or await caller_only_principal(caller=caller)
    await _space(stack, principal)
    return principal, await _task(stack, principal, kind)

async def _tamper(stack: MemoryStack, task_id: Any, column: str, value: Any) -> None:
    async with db(stack).admin_engine.begin() as connection:
        await connection.execute(text(f"ALTER TABLE memory.{TABLE} DISABLE TRIGGER {TRIGGER}"))
        stmt = text(f"UPDATE memory.{TABLE} SET {column}=:value WHERE task_id=:task_id")
        await connection.execute(stmt, {"value": value, "task_id": task_id})
        await connection.execute(text(f"ALTER TABLE memory.{TABLE} ENABLE TRIGGER {TRIGGER}"))

async def _install_insert_hook(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch,
        principal: Any, target: Any, corrupt: bool) -> None:
    original = AsyncSession.execute
    injected = False
    async def execute(session: Any, statement: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal injected
        result = await original(session, statement, *args, **kwargs)
        if not injected and "FROM memory.memory_tasks" in str(statement):
            injected = True
            async with _uow(stack)(CALLER_A) as tx:
                await tx.tasks.insert(target)
                if corrupt:
                    await tx.task_authorizations.insert(TaskAuthorizationBinding.issue(
                        subject=principal, space_id=SPACE, task_id=target.task_id, created_at=NOW))
            if corrupt:
                await _tamper(stack, target.task_id, "owner_digest", "sha256:" + "0" * 64)
        return result
    monkeypatch.setattr(AsyncSession, "execute", execute)

async def _effects(stack: MemoryStack, scope: Any, task_id: Any, events_before: int) -> Any:
    async with _uow(stack)(scope) as tx:
        task = await tx.tasks.get(scope, task_id)
    return (len(stack.external.calls),
        await count_rows(db(stack), "memory_task_reconciliation_leases"),
        await count_rows(db(stack), "memory_export_artifacts"),
        task.status if task else None, task.external_cleanup.value if task else None,
        await count_rows(db(stack), "memory_events") - events_before)

@pytest.mark.parametrize("kind", ["forget", "export"])
async def test_forget_and_export_atomically_persist_task_and_authorization_binding(
    stack: MemoryStack, kind: str) -> None:
    identity = make_identity()
    token = "opaque-scope-token"
    principal, task = await _setup(stack, kind,
        await actor_principal(identity, credential=credential_digest(token)))
    async with _uow(stack)(principal.caller) as tx:
        binding = await tx.task_authorizations.require(principal.caller, task.task_id)
    assert binding.owner_digest == task.owner_digest
    assert binding.authz_context_hash == task.authz_context_hash
    assert binding.credential_generation_digest == credential_digest(token)
    assert binding.credential_not_after == principal.authenticated_caller.not_after
    async with db(stack).admin_engine.connect() as connection:
        query = text(f"SELECT * FROM memory.{TABLE} WHERE tenant_id=:tenant_id "
                     "AND caller_id=:caller_id AND task_id=:task_id")
        params = {"tenant_id": principal.caller.tenant_id,
                  "caller_id": principal.caller.caller_id, "task_id": task.task_id}
        row = (await connection.execute(query, params)).mappings().one()
    serialized = repr(dict(row))
    secrets = ("opaque-scope-token", identity.assertion, str(identity.claims["jti"]))
    assert all(secret not in serialized for secret in secrets)
    assert row["binding_digest"] == binding.binding_digest

@pytest.mark.parametrize("kind", ["forget", "export"])
async def test_task_transaction_rollback_leaves_neither_task_nor_binding(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)

    async def fail(_self: Any, _binding: Any) -> None:
        raise RuntimeError("injected binding failure")
    monkeypatch.setattr(PostgresTaskAuthorizationRepository, "insert", fail)
    with pytest.raises(RuntimeError, match="injected binding failure"):
        await _task(stack, principal, kind)
    assert await count_rows(db(stack), "memory_tasks") == 0
    assert await count_rows(db(stack), TABLE) == 0
    space = await stack.services.spaces.get(principal, SPACE)
    assert (space["status"], space["revision"]) == ("active", 1)

async def test_binding_round_trip_recomputes_actor_context_and_owner_digests(
    stack: MemoryStack) -> None:
    principal, task = await _setup(stack, "export", await actor_principal(make_identity()))
    async with _uow(stack)(principal.caller) as tx:
        binding = await tx.task_authorizations.require(principal.caller, task.task_id)
    mapping = binding.to_mapping()
    assert mapping["created_at"] == "2026-12-05T12:00:00Z"
    edited = mapping | {"created_at": "2026-12-05T12:00:01Z"}
    edited_binding = TaskAuthorizationBinding.from_mapping(edited)
    assert edited_binding.binding_digest != binding.binding_digest
    with pytest.raises(TaskAuthorizationBindingInvalid):
        TaskAuthorizationBinding.from_mapping(edited, created_at=binding.created_at)
    rebuilt = TaskAuthorizationBinding.from_mapping(mapping, created_at=binding.created_at)
    assert rebuilt == binding
    assert binding.actor_context_digest == actor_context_digest(principal.actor.to_mapping())
    assert binding.owner_digest == task_owner_identity_digest(principal.owner_identity.to_mapping())
    assert rebuilt.binding_digest == binding.binding_digest
    await _tamper(stack, task.task_id, "created_at", NOW.replace(second=1))
    with pytest.raises(TaskAuthorizationBindingCorrupt):
        async with _uow(stack)(principal.caller) as tx:
            await tx.task_authorizations.get(principal.caller, task.task_id)

async def test_binding_rejects_token_assertion_jti_and_unknown_fields() -> None:
    principal = await actor_principal(make_identity())
    binding = TaskAuthorizationBinding.issue(
        subject=principal, space_id=SPACE, task_id=uuid4(), created_at=NOW)
    mapping = binding.to_mapping()
    for key in ("token", "assertion", "jti", "unknown"):
        extra = mapping | {key: "secret-value-must-not-leak"}
        with pytest.raises(TaskAuthorizationBindingInvalid) as error:
            TaskAuthorizationBinding.from_mapping(extra, created_at=NOW)
        assert "secret-value-must-not-leak" not in str(error.value)
    invalid = [
        *[("binding_schema_version", value) for value in (True, 1.0, Decimal(1), "1", 2)],
        ("credential_not_after", "bad"), ("credential_not_after", "2026-12-05 12:00:00Z"),
        ("credential_not_after", "2026-12-05T12:00:00+00:00"),
        ("created_at", "2026-12-05T12:00:00.000000Z"), ("created_at", 123),
        ("created_at", "2026-12-05T12:00:00.123Z"),
        ("created_at", "9999-12-31T23:59:59-01:00")]
    for field, value in invalid:
        with pytest.raises(TaskAuthorizationBindingInvalid):
            TaskAuthorizationBinding.from_mapping(mapping | {field: value})
    with pytest.raises(TaskAuthorizationBindingInvalid):
        TaskAuthorizationBinding.from_mapping(cast(Any, []), created_at=NOW)
    bad = replace(principal, authz_context_hash="sha256:" + "0" * 64)
    with pytest.raises(TaskAuthorizationBindingInvalid):
        TaskAuthorizationBinding.issue(subject=bad, space_id=SPACE, task_id=uuid4(), created_at=NOW)

@pytest.mark.parametrize("corrupt", [False, True])
async def test_missing_or_corrupt_binding_fails_closed(stack: MemoryStack, corrupt: bool) -> None:
    principal, template = await _setup(stack)
    if corrupt:
        target = running = template
        await _tamper(stack, target.task_id, "owner_digest", "sha256:" + "0" * 64)
    else:
        target = replace(template, task_id=uuid4())
        running = replace(target, task_id=uuid4(), status=TaskStatus.RUNNING, attempt=1,
            lease_owner="legacy-worker", lease_epoch=1, fencing_epoch=1, acquired_at=NOW,
            lease_expires_at=target.deadline_at, heartbeat_at=NOW, started_at=NOW)
        async with _uow(stack)(principal.caller) as tx:
            await tx.tasks.insert(target)
            await tx.tasks.insert(running)
        async with db(stack).admin_engine.begin() as connection:
            await connection.execute(DELETE_TASK, {"task_id": template.task_id})
        async with _uow(stack)(principal.caller) as tx:
            assert await tx.task_authorizations.get(principal.caller, target.task_id) is None
            assert await tx.tasks.claim(CALLER_A, uuid4(), owner="worker-1", now=NOW) is None
            raw = PostgresTaskRepository(tx.session)
            assert await raw.claim(CALLER_A, uuid4(), owner="worker-1", now=NOW) is None
            assert await raw.claim_reconciliation(CALLER_A, uuid4(), owner="r", now=NOW) is None
            with pytest.raises(TaskAuthorizationBindingMissing):
                await tx.task_authorizations.require(principal.caller, target.task_id)
    events_before = await count_rows(db(stack), "memory_events")
    consolidation = stack.services.consolidation
    assert await consolidation.run_once(principal.caller, uuid4(), owner="worker-1") is None
    expected = TaskAuthorizationBindingCorrupt if corrupt else TaskAuthorizationBindingMissing
    with pytest.raises(expected):
        await consolidation.run_once(principal.caller, target.task_id, owner="worker-1")
    with pytest.raises(expected):
        await consolidation.run_pending(principal.caller, SPACE, owner="reconciler")
    with pytest.raises(expected):
        await consolidation.renew(principal.caller, running, owner="legacy-worker")
    with pytest.raises(expected):
        async with _uow(stack)(CALLER_A) as tx:
            await tx.tasks.renew(CALLER_A, running, owner="legacy-worker", now=NOW)
    effects = await _effects(stack, CALLER_A, target.task_id, events_before)
    assert effects == (0, 0, 0, TaskStatus.QUEUED, "pending_reconciliation", 0)

@pytest.mark.parametrize("corrupt", [False, True])
async def test_run_pending_atomic_binding_gate_closes_preflight_race(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, corrupt: bool) -> None:
    principal, sentinel = await _setup(stack)
    legacy = replace(sentinel, task_id=uuid4())
    consolidation = stack.services.consolidation
    original = consolidation._runner.run_pending

    async def race(*args: Any, **kwargs: Any) -> int:
        async with db(stack).admin_engine.begin() as connection:
            await connection.execute(DELETE_TASK, {"task_id": sentinel.task_id})
        async with _uow(stack)(CALLER_A) as tx:
            await tx.tasks.insert(legacy)
            if corrupt:
                await tx.task_authorizations.insert(TaskAuthorizationBinding.issue(
                    subject=principal, space_id=SPACE, task_id=legacy.task_id, created_at=NOW))
        if corrupt:
            await _tamper(stack, legacy.task_id, "owner_digest", "sha256:" + "0" * 64)
        return await original(*args, **kwargs)
    monkeypatch.setattr(consolidation._runner, "run_pending", race)
    processed, error, events_before = 0, None, await count_rows(db(stack), "memory_events")
    try:
        processed = await consolidation.run_pending(CALLER_A, SPACE, owner="reconciler")
    except (TaskAuthorizationBindingMissing, TaskAuthorizationBindingCorrupt) as raised:
        error = raised
    effects = await _effects(stack, CALLER_A, legacy.task_id, events_before)
    assert (processed, *effects) == (0, 0, 0, 0, TaskStatus.QUEUED,
        "pending_reconciliation", 0)
    expected = TaskAuthorizationBindingCorrupt if corrupt else TaskAuthorizationBindingMissing
    assert isinstance(error, expected)

async def test_memory_app_can_only_select_insert_binding_and_trigger_blocks_update_delete(
    stack: MemoryStack) -> None:
    principal, task = await _setup(stack, "export")
    async with db(stack).admin_engine.connect() as connection:
        grants_sql = text("SELECT privilege_type FROM information_schema.role_table_grants "
            "WHERE table_schema='memory' AND table_name=:table "
            "AND grantee='memory_app' ORDER BY privilege_type")
        privileges = [row[0] for row in await connection.execute(grants_sql, {"table": TABLE})]
        rls_sql = text("SELECT relrowsecurity, relforcerowsecurity, "
            "(SELECT count(*) FROM pg_constraint "
            "WHERE conrelid='memory.memory_task_authorization_bindings'::regclass "
            "AND contype='f' AND confrelid='memory.memory_tasks'::regclass) "
            "FROM pg_class WHERE oid='memory.memory_task_authorization_bindings'::regclass")
        rls = (await connection.execute(rls_sql)).one()
    assert privileges == ["INSERT", "SELECT"]
    assert tuple(rls) == (True, True, 1)
    for statement in (
        f"UPDATE memory.{TABLE} SET owner_digest=owner_digest WHERE task_id=:task_id",
        f"DELETE FROM memory.{TABLE} WHERE task_id=:task_id",
    ):
        with pytest.raises(DBAPIError):
            async with caller_transaction(db(stack).app_factory, principal.caller) as session:
                await session.execute(text(statement), {"task_id": task.task_id})
        with pytest.raises(DBAPIError):
            async with db(stack).admin_engine.begin() as connection:
                await connection.execute(text(statement), {"task_id": task.task_id})
    async with caller_transaction(db(stack).app_factory, principal.caller) as session:
        assert await session.scalar(text(f"SELECT count(*) FROM memory.{TABLE}")) == 1

async def test_binding_rls_is_isolated_by_tenant_and_caller(stack: MemoryStack) -> None:
    scopes = (CALLER_A, CALLER_B, CallerScope("tenant-2", "caller-a"))
    for scope in scopes:
        await _setup(stack, "export", caller=scope)
    for scope in scopes:
        assert await app_count(db(stack), TABLE, scope) == 1
    async with db(stack).app_factory() as session:
        assert await session.scalar(text(f"SELECT count(*) FROM memory.{TABLE}")) == 0

@pytest.mark.parametrize("operation, corrupt",
    [("run_once", True), ("claim_reconciliation", False), ("claim_reconciliation", True)])
async def test_atomic_gate_blocks_post_select_insert(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, operation: str, corrupt: bool) -> None:
    principal, template = await _setup(stack)
    target = replace(template, task_id=uuid4())
    await _install_insert_hook(stack, monkeypatch, principal, target, corrupt)
    events_before = await count_rows(db(stack), "memory_events")
    outcome, error = None, None
    try:
        if operation == "run_once":
            outcome = await stack.services.consolidation.run_once(
                CALLER_A, target.task_id, owner="worker-1")
        else:
            async with _uow(stack)(CALLER_A) as tx:
                outcome = await tx.tasks.claim_reconciliation(
                    CALLER_A, target.task_id, owner="reconciler", now=NOW)
    except Exception as raised:
        error = raised
    effects = await _effects(stack, CALLER_A, target.task_id, events_before)
    assert (outcome is None, *effects, type(error).__name__ if error else None) == (
        True, 0, 0, 0, TaskStatus.QUEUED, "pending_reconciliation", 0, None)
# fmt: on
