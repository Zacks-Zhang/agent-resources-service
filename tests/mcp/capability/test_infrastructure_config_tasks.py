"""绑定配置、视图配置与刷新任务仓储。"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, cast

import pytest
from mcp.capability.infrastructure_support import OTHER_SCOPE, SCOPE, bindings
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresRefreshTaskRepository,
    PostgresViewConfigRepository,
)

RESULT_REVISION = 7


async def _create(
    repository: PostgresRefreshTaskRepository,
    *,
    task_id: str = "task-1",
    idempotency_key: str = "request-1",
    lease_owner: str = "worker-1",
    lease_seconds: int = 30,
) -> bool:
    return await repository.create(
        SCOPE,
        task_id=task_id,
        idempotency_key=idempotency_key,
        lease_owner=lease_owner,
        lease_seconds=lease_seconds,
    )


async def _succeed(
    repository: PostgresRefreshTaskRepository,
    task_id: str = "task-1",
    snapshot_revision: int = 1,
    *,
    lease_owner: str = "worker-1",
    lease_epoch: int = 1,
) -> bool:
    return await repository.finish(
        SCOPE,
        task_id=task_id,
        status="succeeded",
        snapshot_revision=snapshot_revision,
        lease_owner=lease_owner,
        lease_epoch=lease_epoch,
    )


async def _fail(
    repository: PostgresRefreshTaskRepository,
    task_id: str = "task-1",
    error_code: str = "refresh_failed",
    *,
    lease_owner: str = "worker-1",
    lease_epoch: int = 1,
) -> bool:
    return await repository.finish(
        SCOPE,
        task_id=task_id,
        status="failed",
        snapshot_revision=None,
        error_code=error_code,
        lease_owner=lease_owner,
        lease_epoch=lease_epoch,
    )


async def _renew(
    repository: PostgresRefreshTaskRepository,
    *,
    task_id: str = "task-1",
    lease_owner: str = "worker-1",
    lease_epoch: int = 1,
    lease_seconds: int = 60,
) -> bool:
    return await repository.renew(
        SCOPE,
        task_id=task_id,
        lease_owner=lease_owner,
        lease_epoch=lease_epoch,
        lease_seconds=lease_seconds,
    )


def _scope_parameters(task_id: str) -> dict[str, str]:
    return {
        "tenant_id": SCOPE.tenant_id,
        "caller_id": SCOPE.caller_id,
        "workspace_id": SCOPE.workspace_id,
        "task_id": task_id,
    }


async def _lease_row(mcp_postgres: Any, task_id: str) -> Any:
    async with mcp_postgres.admin_engine.connect() as connection:
        result = await connection.execute(
            text(
                """
                SELECT lease_owner, lease_epoch, lease_expires_at, created_at, error_code
                FROM mcp.refresh_tasks
                WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                  AND workspace_id = :workspace_id AND task_id = :task_id
                """
            ),
            _scope_parameters(task_id),
        )
    return result.mappings().one()


async def _lease_expires_at(mcp_postgres: Any, task_id: str) -> datetime:
    value = (await _lease_row(mcp_postgres, task_id))["lease_expires_at"]
    assert isinstance(value, datetime)
    return value


@pytest.mark.asyncio
async def test_bindings_replace_and_load(clean_mcp, mcp_postgres) -> None:
    repository = PostgresBindingConfigRepository(mcp_postgres.app_factory)
    assert await repository.current_bindings(SCOPE) == ()
    await repository.replace_bindings(SCOPE, bindings())
    assert await repository.current_bindings(SCOPE) == bindings()
    replacement = bindings(revision="2")
    await repository.replace_bindings(SCOPE, replacement)
    assert await repository.current_bindings(SCOPE) == replacement


@pytest.mark.asyncio
async def test_bindings_are_caller_scoped(clean_mcp, mcp_postgres) -> None:
    repository = PostgresBindingConfigRepository(mcp_postgres.app_factory)
    await repository.replace_bindings(SCOPE, bindings())
    assert await repository.current_bindings(OTHER_SCOPE) == ()


@pytest.mark.asyncio
async def test_view_config_defaults_to_zero_and_can_be_replaced(clean_mcp, mcp_postgres) -> None:
    repository = PostgresViewConfigRepository(mcp_postgres.app_factory)
    assert await repository.current_config(SCOPE) == ViewConfig(
        exposure_config_revision=0, alias_config_revision=0
    )
    config = ViewConfig(exposure_config_revision=3, alias_config_revision=4)
    await repository.replace_config(SCOPE, config)
    assert await repository.current_config(SCOPE) == config
    assert await repository.current_config(OTHER_SCOPE) == ViewConfig(
        exposure_config_revision=0, alias_config_revision=0
    )


@pytest.mark.asyncio
async def test_refresh_task_lifecycle(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository)
    task = await repository.load(SCOPE, "task-1")
    assert task is not None and task.status == "queued"
    assert task.snapshot_revision is None and task.error_code is None
    assert await repository.load_by_key(SCOPE, "request-1") == task
    assert await _succeed(repository)
    finished = await repository.load(SCOPE, "task-1")
    assert finished is not None
    assert finished.status == "succeeded" and finished.snapshot_revision == 1
    assert not await _fail(repository, error_code="overlay_incomplete")
    assert await repository.load(SCOPE, "task-1") == finished
    assert await _create(repository, task_id="task-2", idempotency_key="request-2")
    assert await _fail(repository, task_id="task-2", error_code="overlay_incomplete")
    failed = await repository.load(SCOPE, "task-2")
    assert failed is not None and failed.status == "failed"
    assert failed.error_code == "overlay_incomplete"


@pytest.mark.asyncio
async def test_idempotency_key_create_race_keeps_one_task(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)

    async def create(task_id: str) -> bool:
        return await _create(repository, task_id=task_id, idempotency_key="shared-request")

    assert await create("task-1") is True
    assert await create("task-2") is False
    assert await repository.load(SCOPE, "task-1") is not None
    assert await repository.load(SCOPE, "task-2") is None
    assert await repository.load_by_key(SCOPE, "shared-request") is not None


@pytest.mark.asyncio
async def test_refresh_task_is_caller_scoped(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository)
    assert await repository.load(OTHER_SCOPE, "task-1") is None
    assert await repository.load_by_key(OTHER_SCOPE, "request-1") is None
    assert await repository.load(SCOPE, "missing") is None
    assert await repository.load_by_key(SCOPE, "missing") is None


@pytest.mark.asyncio
async def test_create_persists_lease_and_nonterminal_shape(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository)
    task = await repository.load(SCOPE, "task-1")
    assert task is not None and task.status == "queued"
    assert task.snapshot_revision is None and task.error_code is None
    row = await _lease_row(mcp_postgres, "task-1")
    assert row["lease_owner"] == "worker-1" and row["lease_epoch"] == 1
    assert row["lease_expires_at"] > row["created_at"] and row["error_code"] is None
    async with mcp_postgres.admin_engine.connect() as connection:
        transaction = await connection.begin()
        try:
            with pytest.raises(DBAPIError):
                await connection.execute(
                    text(
                        """
                        INSERT INTO mcp.refresh_tasks (
                            tenant_id, caller_id, workspace_id, task_id, status,
                            created_at, updated_at
                        ) VALUES (
                            :tenant_id, :caller_id, :workspace_id, :task_id, 'queued',
                            clock_timestamp(), clock_timestamp()
                        )
                        """
                    ),
                    _scope_parameters("task-bad"),
                )
        finally:
            await transaction.rollback()


@pytest.mark.asyncio
async def test_finish_is_fenced_by_owner_and_epoch(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository)
    assert not await _succeed(repository, lease_owner="worker-2")
    assert not await _succeed(repository, lease_epoch=2)
    queued = await repository.load(SCOPE, "task-1")
    assert queued is not None and queued.status == "queued"
    assert await _succeed(repository)
    finished = await repository.load(SCOPE, "task-1")
    assert finished is not None
    assert finished.status == "succeeded" and finished.snapshot_revision == 1
    assert not await _fail(repository)
    assert await repository.load(SCOPE, "task-1") == finished


@pytest.mark.asyncio
async def test_renew_extends_lease_and_rejects_stale_owner(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository)
    before = await _lease_expires_at(mcp_postgres, "task-1")
    assert not await _renew(repository, lease_owner="worker-2")
    assert not await _renew(repository, lease_epoch=2)
    assert await _lease_expires_at(mcp_postgres, "task-1") == before
    assert await _renew(repository)
    assert await _lease_expires_at(mcp_postgres, "task-1") > before
    assert await _succeed(repository)
    assert not await _renew(repository)


@pytest.mark.asyncio
async def test_load_converges_expired_lease_to_refresh_task_lost(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository, task_id="task-1", lease_seconds=1)
    assert await _create(repository, task_id="task-2", idempotency_key="request-2", lease_seconds=1)
    await asyncio.sleep(1.1)
    expired = await repository.load(SCOPE, "task-1")
    assert expired is not None
    assert expired.status == "failed" and expired.error_code == "refresh_task_lost"
    assert expired.snapshot_revision is None
    repeated = await repository.load(SCOPE, "task-1")
    assert repeated == expired
    assert not await _succeed(repository)
    assert await repository.load(SCOPE, "task-1") == expired
    by_key = await repository.load_by_key(SCOPE, "request-2")
    assert by_key is not None and by_key.task_id == "task-2"
    assert by_key.status == "failed" and by_key.error_code == "refresh_task_lost"
    assert by_key.snapshot_revision is None


@pytest.mark.asyncio
async def test_terminal_and_active_tasks_are_not_expired(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    assert await _create(repository, task_id="succeeded", idempotency_key="k-ok", lease_seconds=1)
    assert await _succeed(repository, task_id="succeeded", snapshot_revision=RESULT_REVISION)
    assert await _create(repository, task_id="failed", idempotency_key="k-bad", lease_seconds=1)
    assert await _fail(repository, task_id="failed")
    assert await _create(repository, task_id="active", idempotency_key="k-active")
    await asyncio.sleep(1.1)
    succeeded = await repository.load(SCOPE, "succeeded")
    assert succeeded is not None and succeeded.status == "succeeded"
    assert succeeded.snapshot_revision == RESULT_REVISION and succeeded.error_code is None
    failed = await repository.load(SCOPE, "failed")
    assert failed is not None and failed.status == "failed"
    assert failed.error_code == "refresh_failed"
    active = await repository.load_by_key(SCOPE, "k-active")
    assert active is not None and active.status == "queued"
    assert await repository.load_by_key(SCOPE, "k-ok") == succeeded
    assert await repository.load_by_key(SCOPE, "k-bad") == failed


@pytest.mark.parametrize("lease_seconds", [0, -1, 3601, True, "30"])
@pytest.mark.asyncio
async def test_lease_inputs_are_validated(clean_mcp, mcp_postgres, lease_seconds: object) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    with pytest.raises(ValueError, match="lease_seconds"):
        await _create(repository, lease_seconds=cast("int", lease_seconds))
    with pytest.raises(ValueError, match="lease_seconds"):
        await _renew(repository, lease_seconds=cast("int", lease_seconds))
    assert await repository.load(SCOPE, "task-1") is None


@pytest.mark.parametrize("lease_owner", ["", "bad id"])
@pytest.mark.asyncio
async def test_lease_owner_is_validated(clean_mcp, mcp_postgres, lease_owner: str) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    with pytest.raises(ValueError, match="lease_owner"):
        await _create(repository, lease_owner=lease_owner)
    with pytest.raises(ValueError, match="lease_owner"):
        await _renew(repository, lease_owner=lease_owner)
    with pytest.raises(ValueError, match="lease_owner"):
        await _succeed(repository, lease_owner=lease_owner)
    assert await repository.load(SCOPE, "task-1") is None
