"""tombstone 与清理：删除立即排除检索；后台 404 不恢复可见性；清理失败进入对账并可重试确认。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.api_steps import (
    Caller,
    DocumentSpec,
    accepted_task,
    base,
    create_kb,
    create_text_document,
    delete_document,
    expect_problem,
    hits,
    ingest,
    list_chunks,
    query,
    read_chunk,
    read_document,
)
from knowledge.text.harness import ApiHarness, object_store
from knowledge.text.support import CALLER_A, api_headers, query_rows, read_events
from knowledge.text.worker_steps import run_worker

from ars.domains.knowledge.application.ingestion import KnowledgeWorker
from ars.domains.knowledge.domain import ObjectUnavailable
from ars.domains.knowledge.domain.ports import ObjectStore, StoredObject
from ars.domains.knowledge.domain.tasks import MAX_BASIS_POINTS
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork

pytestmark = pytest.mark.asyncio

NEEDLE = "发布计划"
CONTENT = f"{NEEDLE} 正文：删除后新查询必须立即排除。"
DOCUMENT_COUNT = 2


class FailingDeleteStore:
    """对象存储装饰器：delete 抛 ObjectUnavailable，其余操作委托真实 MinIO。"""

    def __init__(self, inner: ObjectStore) -> None:
        self._inner = inner

    def presign_put(self, **kwargs: Any) -> str:
        return self._inner.presign_put(**kwargs)

    async def put(self, **kwargs: Any) -> None:
        await self._inner.put(**kwargs)

    async def get(self, **kwargs: Any) -> StoredObject:
        return await self._inner.get(**kwargs)

    async def delete(self, **kwargs: Any) -> str:
        raise ObjectUnavailable("object storage request failed (ConnectError)")


class NotFoundStore(FailingDeleteStore):
    """对象存储对不存在的 key 返回 404：delete 以 "not_found" 上报，清理仍视为成功。"""

    async def delete(self, **kwargs: Any) -> str:
        return "not_found"


async def _published(
    api: ApiHarness, *, kb_id: str | None = None, key: str = "doc"
) -> dict[str, Any]:
    kb = kb_id or create_kb(api.client).json()["kb_id"]
    document = create_text_document(
        api.client, kb, DocumentSpec("季度发布计划", CONTENT), Caller(key=key)
    ).json()
    task = accepted_task(ingest(api.client, document["document_id"], Caller(key=f"ingest-{key}")))
    await run_worker(api, task["task_id"], owner="worker-tombstone")
    return {"kb_id": kb, "document": document}


async def _cleanup_task_id(api: ApiHarness, document_id: str) -> UUID:
    rows = await query_rows(
        api.postgres,
        "SELECT task_id FROM knowledge.knowledge_tasks "
        "WHERE kind = 'cleanup' AND :document_id = ANY(document_ids)",
        document_id=UUID(document_id),
    )
    assert len(rows) == 1
    return UUID(str(rows[0][0]))


async def _document_state(api: ApiHarness, document_id: str) -> tuple[str, str, Any]:
    rows = await query_rows(
        api.postgres,
        "SELECT status, cleanup_status, tombstoned_at FROM knowledge.documents "
        "WHERE document_id = :document_id",
        document_id=UUID(document_id),
    )
    return str(rows[0][0]), str(rows[0][1]), rows[0][2]


async def _object_key(api: ApiHarness, document_id: str) -> str:
    rows = await query_rows(
        api.postgres,
        "SELECT object_key FROM knowledge.document_versions WHERE document_id = :document_id",
        document_id=UUID(document_id),
    )
    return str(rows[0][0])


async def _assert_invisible(api: ApiHarness, seeded: dict[str, Any]) -> None:
    document_id = seeded["document"]["document_id"]
    response = query(api.client, [seeded["kb_id"]], NEEDLE)
    assert response.status_code == HTTPStatus.OK
    assert hits(response.json()) == []
    expect_problem(
        read_document(api.client, document_id), HTTPStatus.NOT_FOUND, "document_not_found"
    )
    listing = api.client.get(
        f"{base()}/knowledge-bases/{seeded['kb_id']}/documents", headers=api_headers()
    )
    assert document_id not in [item["document_id"] for item in listing.json()["items"]]
    assert list_chunks(api.client, document_id).status_code == HTTPStatus.NOT_FOUND


async def test_delete_tombstones_immediately_and_cleanup_confirms(api: ApiHarness) -> None:
    seeded = await _published(api)
    document_id = seeded["document"]["document_id"]
    chunk_id = list_chunks(api.client, document_id).json()["chunks"][0]["chunk_id"]
    deleted = delete_document(api.client, document_id)
    assert deleted.status_code == HTTPStatus.OK, deleted.text
    body = deleted.json()
    assert body["status"] == "deleted"
    assert body["cleanup_status"] == "pending"
    assert body["tombstoned_at"] == "2026-12-05T12:00:00Z"
    expect_problem(read_chunk(api.client, chunk_id), HTTPStatus.NOT_FOUND, "chunk_not_found")
    await _assert_invisible(api, seeded)
    again = delete_document(api.client, document_id, Caller(key="delete-again"))
    assert again.status_code == HTTPStatus.OK
    assert again.json()["status"] == "deleted"
    assert (
        len(
            await query_rows(
                api.postgres, "SELECT task_id FROM knowledge.knowledge_tasks WHERE kind = 'cleanup'"
            )
        )
        == 1
    )
    key = await _object_key(api, document_id)
    store = object_store(api.postgres)
    stored = await store.get(key=key, max_bytes=1024)
    assert stored.data.decode() == CONTENT
    task_id = await _cleanup_task_id(api, document_id)
    result = await run_worker(api, task_id, owner="cleanup-worker")
    assert result is not None and result.status.value == "succeeded"
    assert (await _document_state(api, document_id))[:2] == ("deleted", "confirmed")
    with pytest.raises(ObjectUnavailable):
        await store.get(key=key, max_bytes=1024)
    assert await query_rows(api.postgres, "SELECT count(*) FROM knowledge.chunks") == [(0,)]
    types = [event["event_type"] for event in await read_events(api.postgres)]
    assert "knowledge.document.deleted" in types
    assert "knowledge.document.cleanup_confirmed" in types
    await _assert_invisible(api, seeded)


async def test_cleanup_treats_missing_object_as_success(api: ApiHarness) -> None:
    seeded = await _published(api)
    document_id = seeded["document"]["document_id"]
    assert delete_document(api.client, document_id).status_code == HTTPStatus.OK
    await object_store(api.postgres).delete(key=await _object_key(api, document_id))
    task_id = await _cleanup_task_id(api, document_id)
    result = await run_worker(api, task_id, owner="cleanup-worker")
    assert result is not None and result.status.value == "succeeded"
    assert (await _document_state(api, document_id))[:2] == ("deleted", "confirmed")
    await _assert_invisible(api, seeded)


async def test_cleanup_treats_not_found_report_as_success(api: ApiHarness) -> None:
    """兼容对不存在的 key 返回 404 的 S3 实现：not_found 不是失败，文档进入 confirmed。"""

    seeded = await _published(api)
    document_id = seeded["document"]["document_id"]
    assert delete_document(api.client, document_id).status_code == HTTPStatus.OK
    task_id = await _cleanup_task_id(api, document_id)
    reporting = KnowledgeWorker(
        uow=PostgresKnowledgeUnitOfWork(api.postgres.app_factory),
        clock=api.clock,
        objects=NotFoundStore(object_store(api.postgres)),
    )
    result = await reporting.run_once(CALLER_A, task_id, owner="cleanup-not-found")
    assert result is not None and result.status.value == "succeeded"
    assert (await _document_state(api, document_id))[:2] == ("deleted", "confirmed")
    await _assert_invisible(api, seeded)


async def test_cleanup_failure_requires_reconcile_until_retry(api: ApiHarness) -> None:
    seeded = await _published(api)
    document_id = seeded["document"]["document_id"]
    assert delete_document(api.client, document_id).status_code == HTTPStatus.OK
    task_id = await _cleanup_task_id(api, document_id)
    failing = KnowledgeWorker(
        uow=PostgresKnowledgeUnitOfWork(api.postgres.app_factory),
        clock=api.clock,
        objects=FailingDeleteStore(object_store(api.postgres)),
    )
    failed = await failing.run_once(CALLER_A, task_id, owner="cleanup-failing")
    assert failed is not None and failed.status.value == "failed"
    assert failed.error_code == "object_cleanup_failed"
    assert (await _document_state(api, document_id))[:2] == ("deleted", "reconcile_required")
    assert await query_rows(api.postgres, "SELECT count(*) FROM knowledge.chunks") == [(0,)]
    events = await read_events(api.postgres)
    assert "knowledge.document.cleanup_reconcile_required" in [e["event_type"] for e in events]
    await _assert_invisible(api, seeded)
    retried = api.client.post(
        f"{base()}/knowledge/tasks/{task_id}:retry",
        headers=api_headers(idempotency_key="retry-cleanup"),
    )
    retry = accepted_task(retried)
    assert retry["status"] == "queued"
    result = await run_worker(api, retry["task_id"], owner="cleanup-retry")
    assert result is not None and result.status.value == "succeeded"
    assert (await _document_state(api, document_id))[:2] == ("deleted", "confirmed")
    await _assert_invisible(api, seeded)


def _kb_cleanup_status(api: ApiHarness, kb_id: str) -> str:
    response = api.client.get(f"{base()}/knowledge-bases/{kb_id}", headers=api_headers())
    assert response.status_code == HTTPStatus.OK, response.text
    status: str = response.json()["cleanup_status"]
    return status


async def test_deleting_knowledge_base_tombstones_every_document(api: ApiHarness) -> None:
    first = await _published(api, key="doc-1")
    second = await _published(api, kb_id=first["kb_id"], key="doc-2")
    # 先单独删除一个文档（产生文档级清理任务），再删除知识库：两个任务都成功时知识库只收敛一次。
    assert (
        delete_document(api.client, first["document"]["document_id"]).status_code == HTTPStatus.OK
    )
    document_task_id = await _cleanup_task_id(api, first["document"]["document_id"])
    deleted = api.client.delete(
        f"{base()}/knowledge-bases/{first['kb_id']}",
        headers=api_headers(idempotency_key="delete-kb"),
    )
    assert deleted.status_code == HTTPStatus.OK, deleted.text
    assert deleted.json()["cleanup_status"] == "pending"
    for seeded in (first, second):
        assert (await _document_state(api, seeded["document"]["document_id"]))[:2] == (
            "deleted",
            "pending",
        )
    rows = await query_rows(
        api.postgres,
        "SELECT task_id, cardinality(document_ids) FROM knowledge.knowledge_tasks "
        "WHERE kind = 'cleanup' ORDER BY created_at, task_id",
    )
    # 一个文档级清理任务（1 个文档）与一个知识库级清理任务（全部文档）。
    assert sorted(cardinality for (_, cardinality) in rows) == [1, DOCUMENT_COUNT]
    task_id = next(UUID(str(task)) for task, cardinality in rows if cardinality == DOCUMENT_COUNT)
    # 清理失败：知识库聚合与文档一起进入 reconcile_required，并在重试成功后收敛为 confirmed。
    failing = KnowledgeWorker(
        uow=PostgresKnowledgeUnitOfWork(api.postgres.app_factory),
        clock=api.clock,
        objects=FailingDeleteStore(object_store(api.postgres)),
    )
    failed = await failing.run_once(CALLER_A, task_id, owner="cleanup-kb-failing")
    assert failed is not None and failed.status.value == "failed"
    assert _kb_cleanup_status(api, first["kb_id"]) == "reconcile_required"
    assert "knowledge.kb.cleanup_reconcile_required" in [
        e["event_type"] for e in await read_events(api.postgres)
    ]
    retried = api.client.post(
        f"{base()}/knowledge/tasks/{task_id}:retry",
        headers=api_headers(idempotency_key="retry-cleanup-kb"),
    )
    retry = accepted_task(retried)
    result = await run_worker(api, retry["task_id"], owner="cleanup-kb")
    assert result is not None and result.status.value == "succeeded"
    # 清理任务只有 index/publish 两个阶段：成功时进度必须是 10000，而不是 5000。
    assert result.basis_points == MAX_BASIS_POINTS
    for seeded in (first, second):
        assert (await _document_state(api, seeded["document"]["document_id"]))[:2] == (
            "deleted",
            "confirmed",
        )
    assert _kb_cleanup_status(api, first["kb_id"]) == "confirmed"
    # 知识库已收敛后再执行文档级清理任务：不重复改写知识库，也不重复发收敛事件。
    late = await run_worker(api, document_task_id, owner="cleanup-document-late")
    assert late is not None and late.status.value == "succeeded"
    assert _kb_cleanup_status(api, first["kb_id"]) == "confirmed"
    kb_events = [
        e["event_type"]
        for e in await read_events(api.postgres)
        if e["aggregate_id"] == f"kb:{first['kb_id']}"
    ]
    assert kb_events.count("knowledge.kb.cleanup_confirmed") == 1
    assert await query_rows(api.postgres, "SELECT count(*) FROM knowledge.chunks") == [(0,)]
    response = query(api.client, [first["kb_id"]], NEEDLE)
    expect_problem(response, HTTPStatus.NOT_FOUND, "knowledge_base_not_found")
