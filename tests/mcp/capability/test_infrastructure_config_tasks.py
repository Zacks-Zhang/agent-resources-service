"""绑定配置、视图配置与刷新任务仓储。"""

from __future__ import annotations

import pytest
from mcp.capability.infrastructure_support import OTHER_SCOPE, SCOPE, bindings

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresRefreshTaskRepository,
    PostgresViewConfigRepository,
)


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
    assert await repository.create(SCOPE, task_id="task-1", idempotency_key="request-1")
    task = await repository.load(SCOPE, "task-1")
    assert task is not None and task.status == "queued"
    assert task.snapshot_revision is None and task.error_code is None
    assert await repository.load_by_key(SCOPE, "request-1") == task
    await repository.finish(SCOPE, task_id="task-1", status="succeeded", snapshot_revision=1)
    finished = await repository.load(SCOPE, "task-1")
    assert finished is not None and finished.status == "succeeded"
    assert finished.snapshot_revision == 1
    await repository.finish(
        SCOPE,
        task_id="task-1",
        status="failed",
        snapshot_revision=None,
        error_code="overlay_incomplete",
    )
    failed = await repository.load(SCOPE, "task-1")
    assert failed is not None and failed.status == "failed"
    assert failed.error_code == "overlay_incomplete"


@pytest.mark.asyncio
async def test_idempotency_key_create_race_keeps_one_task(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)

    async def create(task_id: str) -> bool:
        return await repository.create(SCOPE, task_id=task_id, idempotency_key="shared-request")

    assert await create("task-1") is True
    assert await create("task-2") is False
    assert await repository.load(SCOPE, "task-1") is not None
    assert await repository.load(SCOPE, "task-2") is None
    assert await repository.load_by_key(SCOPE, "shared-request") is not None


@pytest.mark.asyncio
async def test_refresh_task_is_caller_scoped(clean_mcp, mcp_postgres) -> None:
    repository = PostgresRefreshTaskRepository(mcp_postgres.app_factory)
    await repository.create(SCOPE, task_id="task-1", idempotency_key="request-1")
    assert await repository.load(OTHER_SCOPE, "task-1") is None
    assert await repository.load_by_key(OTHER_SCOPE, "request-1") is None
    assert await repository.load(SCOPE, "missing") is None
    assert await repository.load_by_key(SCOPE, "missing") is None
