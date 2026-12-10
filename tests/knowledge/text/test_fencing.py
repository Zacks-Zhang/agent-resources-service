"""index pointer fencing：租约被接管后，旧 worker 的进度、完成与发布都被拒绝且指针不变。"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.api_steps import (
    Caller,
    DocumentSpec,
    accepted_task,
    create_kb,
    create_text_document,
    ingest,
    read_task,
)
from knowledge.text.harness import ApiHarness, object_store
from knowledge.text.support import CALLER_A, api_headers, query_scalar, read_events

from ars.domains.knowledge.application.ingestion import KnowledgeWorker
from ars.domains.knowledge.application.unit_of_work import KnowledgeUnitOfWork
from ars.domains.knowledge.domain import (
    IndexConfig,
    MimeKind,
    StageName,
    StageProgress,
    StageStatus,
    StaleLease,
    TaskStatus,
)
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork
from ars.domains.knowledge.providers.parsing import parse_and_chunk

pytestmark = pytest.mark.asyncio

PUBLISH_TRANSACTION = 4
INDEX_TRANSACTION = 3
LEASE_OVERRUN = timedelta(seconds=61)
KB_REVISION_AFTER_ONE_PUBLISH = 2
WORKER_1 = "worker-1"
WORKER_2 = "worker-2"
WAIT_SECONDS = 5
CLAIM_ATTEMPTS = [1, 2]
SECOND_CLAIM = 2


class BlockingUnitOfWork:
    """包裹真实 UoW：第 block_at 个事务打开前阻塞，把旧 worker 卡在指定事务之前。"""

    def __init__(self, inner: KnowledgeUnitOfWork, *, block_at: int) -> None:
        self._inner = inner
        self._block_at = block_at
        self.opened = 0
        self.reached = asyncio.Event()
        self.release = asyncio.Event()

    def __call__(self, scope: Any) -> Any:
        @asynccontextmanager
        async def session() -> AsyncGenerator[Any]:
            self.opened += 1
            if self.opened == self._block_at:
                self.reached.set()
                await self.release.wait()
            async with self._inner(scope) as tx:
                yield tx

        return session()


async def _queued_ingest(api: ApiHarness) -> tuple[dict[str, Any], UUID]:
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client,
        kb["kb_id"],
        DocumentSpec("发布计划", "需要发布指针的正文"),
        Caller(key="doc-fence"),
    ).json()
    task = accepted_task(ingest(api.client, document["document_id"], Caller(key="ingest-fence")))
    return kb, UUID(task["task_id"])


async def stale_takeover(api: ApiHarness, task_id: UUID, *, block_at: int) -> dict[str, Any]:
    """旧 worker 卡在 block_at 事务前；推进时钟让租约过期，再由 worker 2 认领并完成。"""

    blocking = BlockingUnitOfWork(
        PostgresKnowledgeUnitOfWork(api.postgres.app_factory), block_at=block_at
    )
    stale_worker = KnowledgeWorker(
        uow=blocking, clock=api.clock, objects=object_store(api.postgres)
    )
    stale_run = asyncio.create_task(stale_worker.run_once(CALLER_A, task_id, owner=WORKER_1))
    await asyncio.wait_for(blocking.reached.wait(), timeout=WAIT_SECONDS)
    api.clock.advance(LEASE_OVERRUN)
    takeover = await api.services.worker.run_once(CALLER_A, task_id, owner=WORKER_2)
    assert takeover is not None and takeover.status is TaskStatus.SUCCEEDED
    blocking.release.set()
    with pytest.raises(StaleLease):
        await stale_run
    return {"task_id": task_id, "takeover": takeover}


async def _takeover_while_stale_worker_blocks(api: ApiHarness, *, block_at: int) -> UUID:
    _, task_id = await _queued_ingest(api)
    outcome = await stale_takeover(api, task_id, block_at=block_at)
    return UUID(str(outcome["task_id"]))


async def test_stale_worker_cannot_publish_after_lease_takeover(api: ApiHarness) -> None:
    kb, task_id = await _queued_ingest(api)
    blocking = BlockingUnitOfWork(
        PostgresKnowledgeUnitOfWork(api.postgres.app_factory), block_at=PUBLISH_TRANSACTION
    )
    stale_worker = KnowledgeWorker(
        uow=blocking, clock=api.clock, objects=object_store(api.postgres)
    )
    stale_run = asyncio.create_task(stale_worker.run_once(CALLER_A, task_id, owner=WORKER_1))
    await asyncio.wait_for(blocking.reached.wait(), timeout=WAIT_SECONDS)
    api.clock.advance(LEASE_OVERRUN)
    takeover = await api.services.worker.run_once(CALLER_A, task_id, owner=WORKER_2)
    assert takeover is not None and takeover.status is TaskStatus.SUCCEEDED
    blocking.release.set()
    with pytest.raises(StaleLease):
        await stale_run
    published = api.client.get(
        f"/api/v1/callers/caller-a/knowledge-bases/{kb['kb_id']}", headers=api_headers()
    ).json()
    assert published["published_index_revision"] == 1
    assert published["revision"] == KB_REVISION_AFTER_ONE_PUBLISH
    view = read_task(api.client, task_id).json()
    assert view["status"] == "succeeded"
    assert view["attempt"] == SECOND_CLAIM
    assert "lease" not in view
    events = await read_events(api.postgres)
    assert [e for e in events if e["event_type"] == "knowledge.kb.index_published"].__len__() == 1
    running = [e for e in events if e["event_type"] == "knowledge.task.running"]
    assert [e["payload"]["attempt"] for e in running] == CLAIM_ATTEMPTS


async def test_stale_worker_blocked_before_index_cannot_write_progress(api: ApiHarness) -> None:
    task_id = await _takeover_while_stale_worker_blocks(api, block_at=INDEX_TRANSACTION)
    view = read_task(api.client, task_id).json()
    assert view["status"] == "succeeded"
    assert view["attempt"] == SECOND_CLAIM
    assert [
        stage["status"] for stage in view["extensions"]["com.omniagent.ars/knowledge"]["stages"]
    ] == [
        "succeeded",
    ] * 4
    chunks = await query_scalar(api.postgres, "SELECT count(*) FROM knowledge.chunks")
    assert chunks == len(parse_and_chunk("需要发布指针的正文", MimeKind.TEXT_PLAIN, IndexConfig()))


async def test_stale_progress_and_finish_writes_are_rejected(api: ApiHarness) -> None:
    _, task_id = await _queued_ingest(api)
    uow = PostgresKnowledgeUnitOfWork(api.postgres.app_factory)
    async with uow(CALLER_A) as tx:
        claimed = await tx.tasks.claim(CALLER_A, task_id, owner=WORKER_1, now=api.clock.now())
    assert claimed is not None and claimed.fencing_epoch == 1
    api.clock.advance(LEASE_OVERRUN)
    async with uow(CALLER_A) as tx:
        taken = await tx.tasks.claim(CALLER_A, task_id, owner=WORKER_2, now=api.clock.now())
    assert taken is not None
    assert taken.fencing_epoch == claimed.fencing_epoch + 1
    progressed = claimed.with_stage(StageProgress(StageName.PARSE, StageStatus.SUCCEEDED))
    async with uow(CALLER_A) as tx:
        with pytest.raises(StaleLease):
            await tx.tasks.save(CALLER_A, progressed, owner=WORKER_1)
    async with uow(CALLER_A) as tx:
        with pytest.raises(StaleLease):
            await tx.tasks.save(
                CALLER_A,
                progressed.with_stage(StageProgress(StageName.PUBLISH, StageStatus.SUCCEEDED)),
                owner=WORKER_1,
            )
        with pytest.raises(StaleLease):
            await tx.tasks.save(CALLER_A, taken, owner="worker-unknown")
        current = await tx.tasks.get(CALLER_A, task_id)
    assert current is not None
    assert current.lease_owner == WORKER_2
    assert current.status is TaskStatus.RUNNING
    assert current.stage(StageName.PARSE).status is StageStatus.PENDING
    assert current.basis_points == 0
