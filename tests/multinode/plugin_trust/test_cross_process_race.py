from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from integration.plugin_trust.runtime import (
    LOCAL_PASSWORD,
    FakeSigner,
    FakeVerifier,
    caller_transaction,
)
from integration.plugin_trust.test_trust_registry import _seed
from sqlalchemy import text

from ars.plugin_runtime.trust import TrustRegistry, TrustScope


@pytest.mark.asyncio
async def test_two_os_processes_commit_only_one_scope_sequence(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier())
        await _seed(registry)
        sequence = await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))

    worker = Path(__file__).with_name("worker.py")
    database_url = (
        f"postgresql+asyncpg://plugin_trust_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/ars_persistence"
    )
    start_at = str(time.time() + 1.0)
    processes = [
        subprocess.Popen(
            [sys.executable, str(worker), database_url, suffix, str(sequence), start_at],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=os.environ.copy(),
        )
        for suffix in ("process-a", "process-b")
    ]
    completed = [process.communicate(timeout=30) for process in processes]
    assert [process.returncode for process in processes] == [0, 0], completed
    outcomes = [json.loads(stdout) for stdout, _ in completed]
    assert outcomes.count({"status": "committed", "trust_seq": sequence}) == 1
    assert outcomes.count({"status": "SequenceConflict"}) == 1

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        counts = (
            await session.execute(
                text("""
            SELECT
              (SELECT count(*) FROM plugin_trust.events WHERE trust_seq = :sequence),
              (SELECT count(*) FROM plugin_trust.revocations WHERE trust_seq = :sequence),
              (SELECT count(*) FROM plugin_trust.audit_records WHERE trust_seq = :sequence),
              (SELECT count(*) FROM plugin_trust.outbox WHERE trust_seq = :sequence)
        """),
                {"sequence": sequence},
            )
        ).one()
    assert counts == (1, 1, 1, 1)
