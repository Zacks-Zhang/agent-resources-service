"""两个独立 runtime 进程共享同一 PostgreSQL 与 MinIO：进程 2 删除文档后，进程 1 的新检索为空。"""

from __future__ import annotations

import asyncio
import json
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from knowledge.text.runtime import KnowledgePostgres
from sqlalchemy import text

from ars.domains.knowledge.domain import DocumentStatus

WORKER = Path(__file__).with_name("multinode_worker.py")
TESTS_DIR = Path(__file__).resolve().parents[2]
TIMEOUT_SECONDS = 120
WARM_HITS = 1
AFTER_HITS = 0


def _command(postgres: KnowledgePostgres, mode: str, document_id: str | None = None) -> list[str]:
    command = [
        sys.executable,
        str(WORKER),
        "--mode",
        mode,
        "--database-url",
        postgres.url("knowledge_app"),
        "--s3-endpoint",
        postgres.s3_endpoint,
        "--bucket",
        postgres.bucket,
    ]
    if document_id is not None:
        command += ["--document-id", document_id]
    return command


def _read_line(reader: subprocess.Popen[str]) -> dict[str, Any]:
    """读取 worker 的一行 JSON；进程提前退出时把 stderr 带入失败信息。"""

    assert reader.stdout is not None and reader.stderr is not None
    stdout = reader.stdout
    lines: queue.Queue[str] = queue.Queue()
    threading.Thread(target=lambda: lines.put(stdout.readline()), daemon=True).start()
    line = lines.get(timeout=TIMEOUT_SECONDS)
    if not line:
        reader.kill()
        detail = reader.stderr.read()
        raise AssertionError(f"worker 进程提前退出: {detail[-2000:]}")
    return json.loads(line)


@pytest.mark.usefixtures("clean_knowledge")
def test_other_process_tombstone_is_visible_to_a_stale_reader(
    knowledge_postgres: KnowledgePostgres,
) -> None:
    reader = subprocess.Popen(
        _command(knowledge_postgres, "reader"),
        env={"PYTHONPATH": str(TESTS_DIR)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        warm = _read_line(reader)
        assert warm == {"phase": "warm", "hits": WARM_HITS}
        document_id = _document_id(knowledge_postgres)
        deleted = subprocess.run(
            _command(knowledge_postgres, "deleter", document_id),
            env={"PYTHONPATH": str(TESTS_DIR)},
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
        assert deleted.returncode == 0, deleted.stderr
        outcome = json.loads(deleted.stdout.strip().splitlines()[-1])
        assert outcome["phase"] == "deleted"
        assert outcome["status"] == DocumentStatus.DELETED.value
        assert outcome["cleanup_status"] == "pending"
        assert reader.stdin is not None
        reader.stdin.write("continue\n")
        reader.stdin.flush()
        after = _read_line(reader)
        assert after == {"phase": "after", "hits": AFTER_HITS}
        reader.communicate(timeout=TIMEOUT_SECONDS)
    finally:
        if reader.poll() is None:
            reader.kill()
        reader.communicate(timeout=TIMEOUT_SECONDS)
    assert reader.returncode == 0


def _document_id(postgres: KnowledgePostgres) -> str:
    """删除进程需要目标文档 id；从数据库读取 reader 刚创建的唯一文档。"""

    async def read() -> str:
        async with postgres.admin_engine.connect() as connection:
            value = await connection.scalar(text("SELECT document_id FROM knowledge.documents"))
            return str(value)

    return asyncio.run(read())
