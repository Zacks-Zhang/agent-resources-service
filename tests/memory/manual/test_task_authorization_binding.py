from __future__ import annotations

from dataclasses import replace
from typing import Any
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

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
TABLE = "memory_task_authorization_bindings"
TRIGGER = "memory_task_authorization_bindings_immutable"


def _uow(stack: MemoryStack) -> PostgresMemoryUnitOfWork:
    return PostgresMemoryUnitOfWork(db(stack).app_factory)


async def _space(stack: MemoryStack, principal: Any, space_id: str = SPACE) -> None:
    await stack.services.spaces.create(
        principal, space_id=space_id, retention_days=None, idempotency_key=f"space-{space_id}"
    )


async def _task(stack: MemoryStack, principal: Any, kind: str, *, space_id: str = SPACE) -> Any:
    if kind == "forget":
        accepted = await stack.services.consolidation.forget(
            principal, space_id=space_id, reason="cleanup", idempotency_key="forget-1"
        )
    else:
        accepted = await stack.services.consolidation.export(
            principal, space_id=space_id, max_items=10, idempotency_key="export-1"
        )
    return accepted.task


async def _tamper(stack: MemoryStack, task_id: Any, column: str, value: Any) -> None:
    async with db(stack).admin_engine.begin() as connection:
        await connection.execute(text(f"ALTER TABLE memory.{TABLE} DISABLE TRIGGER {TRIGGER}"))
        stmt = text(f"UPDATE memory.{TABLE} SET {column}=:value WHERE task_id=:task_id")
        await connection.execute(stmt, {"value": value, "task_id": task_id})
        await connection.execute(text(f"ALTER TABLE memory.{TABLE} ENABLE TRIGGER {TRIGGER}"))


@pytest.mark.parametrize("kind", ["forget", "export"])
async def test_forget_and_export_atomically_persist_task_and_authorization_binding(
    stack: MemoryStack, kind: str
) -> None:
    identity = make_identity()
    token = "opaque-scope-token"
    principal = await actor_principal(identity, credential=credential_digest(token))
    await _space(stack, principal)
    task = await _task(stack, principal, kind)
    async with _uow(stack)(principal.caller) as tx:
        binding = await tx.task_authorizations.require(principal.caller, task.task_id)
    assert binding.owner_digest == task.owner_digest
    assert binding.authz_context_hash == task.authz_context_hash
    assert binding.credential_generation_digest == credential_digest(token)
    assert binding.credential_not_after == principal.authenticated_caller.not_after
    async with db(stack).admin_engine.connect() as connection:
        row = (
            (
                await connection.execute(
                    text(
                        f"SELECT * FROM memory.{TABLE} WHERE tenant_id=:tenant_id "
                        "AND caller_id=:caller_id AND task_id=:task_id"
                    ),
                    {
                        "tenant_id": principal.caller.tenant_id,
                        "caller_id": principal.caller.caller_id,
                        "task_id": task.task_id,
                    },
                )
            )
            .mappings()
            .one()
        )
    serialized = repr(dict(row))
    assert "opaque-scope-token" not in serialized
    assert identity.assertion not in serialized
    assert str(identity.claims["jti"]) not in serialized
    assert row["binding_digest"] == binding.binding_digest


@pytest.mark.parametrize("kind", ["forget", "export"])
async def test_task_transaction_rollback_leaves_neither_task_nor_binding(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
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
    assert space["status"] == "active"
    assert space["revision"] == 1


async def test_binding_round_trip_recomputes_actor_context_and_owner_digests(
    stack: MemoryStack,
) -> None:
    principal = await actor_principal(make_identity())
    await _space(stack, principal)
    task = await _task(stack, principal, "export")
    async with _uow(stack)(principal.caller) as tx:
        binding = await tx.task_authorizations.require(principal.caller, task.task_id)
    mapping = binding.to_mapping()
    assert mapping["created_at"] == "2026-12-05T12:00:00Z"
    edited = mapping | {"created_at": "2026-12-05T12:00:01Z"}
    edited_binding = TaskAuthorizationBinding.from_mapping(edited)
    assert edited_binding.binding_digest != binding.binding_digest
    with pytest.raises(TaskAuthorizationBindingInvalid):
        TaskAuthorizationBinding.from_mapping(edited, created_at=binding.created_at)
    assert TaskAuthorizationBinding.from_mapping(mapping, created_at=binding.created_at) == binding
    assert binding.actor_context_digest == actor_context_digest(principal.actor.to_mapping())
    assert binding.owner_digest == task_owner_identity_digest(principal.owner_identity.to_mapping())
    assert (
        binding.binding_digest
        == TaskAuthorizationBinding.from_mapping(
            mapping, created_at=binding.created_at
        ).binding_digest
    )
    await _tamper(stack, task.task_id, "created_at", NOW.replace(second=1))
    with pytest.raises(TaskAuthorizationBindingCorrupt):
        async with _uow(stack)(principal.caller) as tx:
            await tx.task_authorizations.get(principal.caller, task.task_id)


async def test_binding_rejects_token_assertion_jti_and_unknown_fields() -> None:
    principal = await actor_principal(make_identity())
    binding = TaskAuthorizationBinding.issue(
        subject=principal, space_id=SPACE, task_id=uuid4(), created_at=NOW
    )
    mapping = binding.to_mapping()
    for key in ("token", "assertion", "jti", "unknown"):
        extra = mapping | {key: "secret-value-must-not-leak"}
        with pytest.raises(TaskAuthorizationBindingInvalid) as error:
            TaskAuthorizationBinding.from_mapping(extra, created_at=NOW)
        assert "secret-value-must-not-leak" not in str(error.value)
    for field, value in (("binding_schema_version", True), ("credential_not_after", "bad")):
        with pytest.raises(TaskAuthorizationBindingInvalid):
            TaskAuthorizationBinding.from_mapping(mapping | {field: value}, created_at=NOW)
    with pytest.raises(TaskAuthorizationBindingInvalid):
        non_mapping: Any = []
        TaskAuthorizationBinding.from_mapping(non_mapping, created_at=NOW)
    with pytest.raises(TaskAuthorizationBindingInvalid):
        TaskAuthorizationBinding.issue(
            subject=replace(principal, authz_context_hash="sha256:" + "0" * 64),
            space_id=SPACE,
            task_id=uuid4(),
            created_at=NOW,
        )


async def test_missing_binding_fails_closed_and_blocks_claim(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    task = await _task(stack, principal, "forget")
    legacy = replace(task, task_id=uuid4())
    # fmt: off
    running = replace(legacy, task_id=uuid4(), status=TaskStatus.RUNNING, attempt=1,
        lease_owner="legacy-worker", lease_epoch=1, fencing_epoch=1, acquired_at=NOW,
        lease_expires_at=legacy.deadline_at, heartbeat_at=NOW, started_at=NOW)
    # fmt: on
    async with _uow(stack)(principal.caller) as tx:
        await tx.tasks.insert(legacy)
        await tx.tasks.insert(running)
    async with _uow(stack)(principal.caller) as tx:
        assert await tx.task_authorizations.get(principal.caller, legacy.task_id) is None
        assert await tx.tasks.claim(CALLER_A, uuid4(), owner="worker-1", now=NOW) is None
        with pytest.raises(TaskAuthorizationBindingMissing):
            await tx.task_authorizations.require(principal.caller, legacy.task_id)
    consolidation = stack.services.consolidation
    assert await consolidation.run_once(principal.caller, uuid4(), owner="worker-1") is None
    with pytest.raises(TaskAuthorizationBindingMissing):
        await consolidation.run_once(principal.caller, legacy.task_id, owner="worker-1")
    with pytest.raises(TaskAuthorizationBindingMissing):
        await consolidation.run_pending(principal.caller, SPACE, owner="reconciler")
    with pytest.raises(TaskAuthorizationBindingMissing):
        await consolidation.renew(principal.caller, running, owner="legacy-worker")
    assert stack.external.calls == []
    assert await count_rows(db(stack), "memory_task_reconciliation_leases") == 0
    async with _uow(stack)(principal.caller) as tx:
        unchanged = await tx.tasks.get(principal.caller, legacy.task_id)
    assert unchanged is not None and unchanged.status is TaskStatus.QUEUED


async def test_corrupt_binding_fails_closed_before_claim_or_provider(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    task = await _task(stack, principal, "forget")
    await _tamper(stack, task.task_id, "owner_digest", "sha256:" + "0" * 64)
    consolidation = stack.services.consolidation
    with pytest.raises(TaskAuthorizationBindingCorrupt):
        await consolidation.run_once(principal.caller, task.task_id, owner="worker-1")
    with pytest.raises(TaskAuthorizationBindingCorrupt):
        await consolidation.run_pending(principal.caller, SPACE, owner="reconciler")
    with pytest.raises(TaskAuthorizationBindingCorrupt):
        await consolidation.renew(principal.caller, task, owner="worker-1")
    assert stack.external.calls == []
    assert await count_rows(db(stack), "memory_task_reconciliation_leases") == 0
    async with _uow(stack)(principal.caller) as tx:
        unchanged = await tx.tasks.get(principal.caller, task.task_id)
    assert unchanged is not None and unchanged.status is TaskStatus.QUEUED


async def test_memory_app_can_only_select_insert_binding_and_trigger_blocks_update_delete(
    stack: MemoryStack,
) -> None:
    principal = await caller_only_principal()
    await _space(stack, principal)
    task = await _task(stack, principal, "export")
    async with db(stack).admin_engine.connect() as connection:
        privileges = [
            row[0]
            for row in await connection.execute(
                text(
                    "SELECT privilege_type FROM information_schema.role_table_grants "
                    "WHERE table_schema='memory' AND table_name=:table "
                    "AND grantee='memory_app' ORDER BY privilege_type"
                ),
                {"table": TABLE},
            )
        ]
        rls = (
            await connection.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                    "WHERE oid='memory.memory_task_authorization_bindings'::regclass"
                )
            )
        ).one()
        foreign_keys = await connection.scalar(
            text(
                "SELECT count(*) FROM pg_constraint "
                "WHERE conrelid='memory.memory_task_authorization_bindings'::regclass "
                "AND contype='f' AND confrelid='memory.memory_tasks'::regclass"
            )
        )
    assert privileges == ["INSERT", "SELECT"]
    assert tuple(rls) == (True, True)
    assert foreign_keys == 1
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
        principal = await caller_only_principal(caller=scope)
        await _space(stack, principal)
        await _task(stack, principal, "export")
    for scope in scopes:
        assert await app_count(db(stack), TABLE, scope) == 1
    async with db(stack).app_factory() as session:
        assert await session.scalar(text(f"SELECT count(*) FROM memory.{TABLE}")) == 0
