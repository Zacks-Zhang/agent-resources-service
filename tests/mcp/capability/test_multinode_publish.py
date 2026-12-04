"""两个独立 runtime 进程对同一 PostgreSQL 发布：单赢家且失败方不写字节。"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from bdd_support import LoopRunner, binding
from mcp.capability.runtime import McpPostgres
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.mcp.domain.scope import CallerScope

WORKER = Path(__file__).with_name("multinode_worker.py")
WORKER_COUNT = 2


@pytest.fixture
def runner(clean_mcp: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


def test_two_processes_produce_a_single_head_advance(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    scope = CallerScope("tenant-1", "caller-a", "ws-1")
    stack = runner.stack(mcp_postgres, scope)

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    private = stack.private_keys.entries[("key-1", 1)]
    command = [
        sys.executable,
        str(WORKER),
        "--database-url",
        mcp_postgres.url("mcp_app"),
        "--tenant-id",
        "tenant-1",
        "--caller-id",
        "caller-a",
        "--workspace-id",
        "ws-1",
        "--key-id",
        "key-1",
        "--private-jwk",
        json.dumps(private),
        "--head-epoch",
        "0",
        "--snapshot-revision",
        "0",
        "--overlay-revision",
        "0",
        "--actor",
        "worker",
    ]
    environment = {"PYTHONPATH": str(Path(__file__).resolve().parents[2])}
    processes = [
        subprocess.Popen(
            command,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(WORKER_COUNT)
    ]
    outputs = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=120)
        assert process.returncode == 0, stderr.decode()
        outputs.append(json.loads(stdout.decode().strip().splitlines()[-1]))
    statuses = sorted(item["status"] for item in outputs)
    assert statuses == ["expected_base_mismatch", "published"]
    head = runner.run(stack.head())
    assert head is not None and head.head_epoch == 1
    assert runner.run(_snapshot_count(mcp_postgres)) == 1


async def _snapshot_count(postgres: McpPostgres) -> int:
    engine = create_async_engine(postgres.url("ars_admin"), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            value = await connection.execute(text("SELECT count(*) FROM mcp.capability_snapshots"))
            return int(value.scalar_one())
    finally:
        await engine.dispose()
