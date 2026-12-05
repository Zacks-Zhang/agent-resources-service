"""事件：与状态变化同事务（seq 连续、payload 脱敏与哈希）、回滚不残留、删除清理幂等副本。"""

from __future__ import annotations

import re
from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.api_steps import (
    Caller,
    DocumentSpec,
    accepted_task,
    create_kb,
    create_text_document,
    delete_document,
    ingest,
)
from knowledge.text.harness import ApiHarness
from knowledge.text.support import CALLER_A, payload_text, query_rows, read_events
from knowledge.text.worker_steps import run_worker

from ars.domains.knowledge.domain.events import knowledge_event
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork
from ars.kernel.events.models import digest

pytestmark = pytest.mark.asyncio

TITLE = "事件文档"
TEXT = "事件 正文：payload 绝不包含这段文字。"
TRACE_ID = re.compile(r"^[0-9a-f]{32}$")
ROLLBACK = "rollback-probe"
EXPECTED_TYPES = {
    "knowledge.kb.created",
    "knowledge.document.created",
    "knowledge.document.version_created",
    "knowledge.task.queued",
    "knowledge.task.running",
    "knowledge.task.succeeded",
    "knowledge.document.deleted",
}
FULL_BASIS_POINTS = 10000
REMAINING_OPERATIONS = {"create_knowledge_base", "ingest_document", "delete_document"}


async def _lifecycle(api: ApiHarness) -> dict[str, Any]:
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec(TITLE, TEXT), Caller(key="doc-events")
    ).json()
    task = accepted_task(ingest(api.client, document["document_id"], Caller(key="ingest-events")))
    await run_worker(api, task["task_id"], owner="worker-events")
    assert delete_document(api.client, document["document_id"]).status_code == HTTPStatus.OK
    return {"kb": kb, "document": document, "task": task}


async def test_lifecycle_events_are_continuous_hashed_and_redacted(api: ApiHarness) -> None:
    seeded = await _lifecycle(api)
    events = await read_events(api.postgres)
    assert {event["event_type"] for event in events} >= EXPECTED_TYPES
    by_aggregate: dict[str, list[int]] = {}
    for event in events:
        by_aggregate.setdefault(str(event["aggregate_id"]), []).append(int(event["aggregate_seq"]))
        assert TRACE_ID.fullmatch(str(event["trace_id"]))
        assert event["payload_hash"] == "sha256:" + digest(event["payload"]).removeprefix("sha256:")
    for sequences in by_aggregate.values():
        assert sequences == list(range(1, len(sequences) + 1))
    assert f"document:{seeded['document']['document_id']}" in by_aggregate
    assert f"task:{seeded['task']['task_id']}" in by_aggregate
    rows = await query_rows(
        api.postgres,
        "SELECT domain, tenant_id, caller_id, schema_version, published_at "
        "FROM knowledge.knowledge_events",
    )
    assert {row[0] for row in rows} == {"knowledge"}
    assert {(row[1], row[2]) for row in rows} == {(CALLER_A.tenant_id, CALLER_A.caller_id)}
    assert {row[3] for row in rows} == {"1.0.0"}
    dumped = await payload_text(api.postgres)
    for forbidden in (TEXT, TITLE, "knowledge/", "token-", "X-ARS"):
        assert forbidden not in dumped


async def test_rollback_leaves_no_event_or_business_row(api: ApiHarness) -> None:
    async def counts() -> tuple[int, int]:
        events = await query_rows(api.postgres, "SELECT count(*) FROM knowledge.knowledge_events")
        documents = await query_rows(api.postgres, "SELECT count(*) FROM knowledge.documents")
        return int(events[0][0]), int(documents[0][0])

    before = await counts()
    uow = PostgresKnowledgeUnitOfWork(api.postgres.app_factory)

    async def rolling_back() -> None:
        async with uow(CALLER_A) as tx:
            await tx.events.append(
                knowledge_event(
                    CALLER_A,
                    "kb:rollback",
                    "knowledge.kb.updated",
                    {"revision": 1},
                    occurred_at=api.clock.now(),
                )
            )
            raise RuntimeError(ROLLBACK)

    with pytest.raises(RuntimeError, match=ROLLBACK):
        await rolling_back()
    assert await counts() == before
    leftover = await query_rows(
        api.postgres,
        "SELECT count(*) FROM knowledge.knowledge_events WHERE aggregate_id = 'kb:rollback'",
    )
    assert leftover == [(0,)]


async def test_deleting_document_removes_its_idempotency_copies(api: ApiHarness) -> None:
    seeded = await _lifecycle(api)
    document_id = UUID(seeded["document"]["document_id"])
    remaining = await query_rows(
        api.postgres,
        "SELECT count(*) FROM knowledge.knowledge_idempotency "
        "WHERE :document_id = ANY(document_ids)",
        document_id=document_id,
    )
    assert remaining == [(0,)]
    operations = await query_rows(
        api.postgres, "SELECT operation, response_status FROM knowledge.knowledge_idempotency"
    )
    assert {row[0] for row in operations} == REMAINING_OPERATIONS
    delete_rows = [row for row in operations if row[0] == "delete_document"]
    assert delete_rows[0][1] == HTTPStatus.OK
    assert "create_document_from_text" not in {row[0] for row in operations}


async def test_index_published_event_accompanies_task_success(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("发布", "发布 正文"), Caller(key="doc-publish")
    ).json()
    task = accepted_task(ingest(api.client, document["document_id"], Caller(key="ingest-publish")))
    await run_worker(api, task["task_id"], owner="worker-publish")
    events = await read_events(api.postgres)
    succeeded = [e for e in events if e["event_type"] == "knowledge.task.succeeded"]
    published = [e for e in events if e["event_type"] == "knowledge.kb.index_published"]
    assert len(succeeded) == 1 and len(published) == 1
    assert published[0]["payload"] == {
        "kb_id": kb["kb_id"],
        "index_revision": 1,
        "revision": 2,
    }
    assert succeeded[0]["payload"]["status"] == "succeeded"
    assert succeeded[0]["payload"]["basis_points"] == FULL_BASIS_POINTS
