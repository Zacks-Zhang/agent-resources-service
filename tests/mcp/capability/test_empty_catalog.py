"""空目录也必须能发布完整 overlay（mapping_count=0）。"""

from __future__ import annotations

from typing import Any

import pytest
from bdd_support import LoopRunner, binding
from mcp.capability.runtime import McpPostgres

from ars.domains.mcp.domain.scope import CallerScope


@pytest.fixture
def runner(clean_mcp: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


def test_empty_catalog_publishes_a_complete_overlay(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    scope = CallerScope("tenant-1", "caller-a", "ws-1")
    stack = runner.stack(mcp_postgres, scope)

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery.items = ()
    outcome = runner.run(stack.refresh())
    assert outcome.status == "published"
    view = runner.run(stack.view_service.open_capability_view(scope))
    assert view.overlay.mapping_count == 0
    assert view.snapshot.mappings == ()
