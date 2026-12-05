"""两个独立进程共享同一 PostgreSQL：进程 2 forget 后，进程 1 的缓存必须失效且检索为空。"""

from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from memory.manual.runtime import MemoryPostgres
from memory.manual.support import LoopRunner
from sqlalchemy import text

from ars.domains.memory.domain import SpaceStatus

WORKER = Path(__file__).with_name("multinode_worker.py")
TESTS_DIR = Path(__file__).resolve().parents[2]
TIMEOUT_SECONDS = 120
ITEMS = 2
PUTS_AFTER_FORGET = 1


@pytest.fixture
def runner(clean_memory: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


def _command(postgres: MemoryPostgres, mode: str) -> list[str]:
    return [
        sys.executable,
        str(WORKER),
        "--mode",
        mode,
        "--database-url",
        postgres.url("memory_app"),
    ]


def _read_line(stream: Any) -> str:
    lines: queue.Queue[str] = queue.Queue()
    threading.Thread(target=lambda: lines.put(stream.readline()), daemon=True).start()
    return lines.get(timeout=TIMEOUT_SECONDS)


def test_other_process_forget_invalidates_reader_cache(
    runner: Any, memory_postgres: MemoryPostgres
) -> None:
    reader = subprocess.Popen(
        _command(memory_postgres, "reader"),
        env={"PYTHONPATH": str(TESTS_DIR)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        warm = json.loads(_read_line(reader.stdout))
        assert warm == {
            "phase": "warm",
            "items": ITEMS,
            "puts": 1,
            "hits": 0,
            "invalidations": 0,
        }
        forgotten = subprocess.run(
            _command(memory_postgres, "forgetter"),
            env={"PYTHONPATH": str(TESTS_DIR)},
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
        assert forgotten.returncode == 0, forgotten.stderr
        outcome = json.loads(forgotten.stdout.strip().splitlines()[-1])
        assert outcome["phase"] == "forgotten"
        assert outcome["status"] == "succeeded"
        assert outcome["invalidations"] == 1
        assert reader.stdin is not None
        reader.stdin.write("continue\n")
        reader.stdin.flush()
        after = json.loads(_read_line(reader.stdout))
        assert after == {
            "phase": "after",
            "items": 0,
            "puts": PUTS_AFTER_FORGET,
            "hits": 0,
            "invalidations": 0,
        }
        reader.communicate(timeout=TIMEOUT_SECONDS)
    finally:
        if reader.poll() is None:
            reader.kill()
        reader.communicate(timeout=TIMEOUT_SECONDS)
    assert reader.returncode == 0

    async def database_state() -> Any:
        async with memory_postgres.admin_engine.connect() as connection:
            spaces = await connection.execute(
                text("SELECT status, revision FROM memory.memory_spaces")
            )
            items = await connection.execute(
                text("SELECT status FROM memory.memory_items ORDER BY item_id")
            )
            return spaces.all(), items.all()

    spaces, items = runner.run(database_state())
    assert len(spaces) == 1
    assert spaces[0][0] == SpaceStatus.FORGOTTEN.value
    assert spaces[0][1] > 1
    assert [status for (status,) in items] == ["forgotten"] * ITEMS
