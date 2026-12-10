"""摄入 worker（真实 PostgreSQL + MinIO）：阶段进度、幂等、中断后只补未完成 chunk、失败文档。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.api_steps import (
    Caller,
    DocumentSpec,
    KbSpec,
    accepted_task,
    base,
    create_kb,
    create_text_document,
    expect_problem,
    ingest,
    list_chunks,
    read_task,
)
from knowledge.text.harness import ApiHarness, object_store
from knowledge.text.support import api_headers, query_scalar, read_events
from knowledge.text.test_upload import UploadSpec, _complete, _create_session, _put
from knowledge.text.worker_steps import (
    assert_succeeded,
    chunk_rows,
    ingest_and_run,
    remove_chunks_from,
    run_worker,
    stage_status,
)

from ars.domains.knowledge.application.ingestion import chunk_digest
from ars.domains.knowledge.domain import IndexConfig, MimeKind
from ars.domains.knowledge.providers.parsing import parse_and_chunk

pytestmark = pytest.mark.asyncio

CONTENT = "季度 发布计划 的第一段。\n\n第二段说明引用定位与全文检索。"
KEPT_CHUNKS = 2
KB_REVISION_AFTER_PUBLISH = 2
ABSENT_TASK = UUID(int=404)


async def _kb(api: ApiHarness) -> dict[str, Any]:
    response = create_kb(api.client, KbSpec())
    assert response.status_code == HTTPStatus.CREATED, response.text
    return response.json()


async def _versions(api: ApiHarness, document_id: str) -> list[dict[str, Any]]:
    response = api.client.get(
        f"{base()}/knowledge-documents/{document_id}/versions", headers=api_headers()
    )
    assert response.status_code == HTTPStatus.OK, response.text
    return response.json()["versions"]


async def _object_key(api: ApiHarness, document_id: str) -> str:
    return str(
        await query_scalar(
            api.postgres,
            "SELECT object_key FROM knowledge.document_versions WHERE document_id = :document_id",
            document_id=UUID(document_id),
        )
    )


async def test_ingest_completes_all_stages_and_publishes_index(api: ApiHarness) -> None:
    kb = await _kb(api)
    run = await ingest_and_run(api, kb["kb_id"], DocumentSpec("发布计划", CONTENT))
    assert run["result"] is not None and run["result"].status.value == "succeeded"
    view = run["view"]
    assert_succeeded(view)
    extension = view["extensions"]["com.omniagent.ars/knowledge"]
    assert extension["kb_id"] == kb["kb_id"]
    assert extension["kind"] == "ingest"
    assert extension["document_ids"] == [run["document"]["document_id"]]
    assert extension["index_revision"] == 1
    assert extension["failed_documents"] == []
    assert "lease" not in view
    assert "?published=true" in view["result_ref"]
    published = api.client.get(
        f"{base()}/knowledge-bases/{kb['kb_id']}", headers=api_headers()
    ).json()
    assert published["published_index_revision"] == 1
    assert published["target_index_revision"] == 1
    assert published["revision"] == KB_REVISION_AFTER_PUBLISH
    version = (await _versions(api, run["document"]["document_id"]))[0]
    assert version["parse_status"] == "parsed"
    config = IndexConfig()
    drafts = parse_and_chunk(CONTENT, MimeKind.TEXT_PLAIN, config)
    expected = {chunk_digest(config.config_digest, UUID(version["version_id"]), d) for d in drafts}
    rows = await chunk_rows(api, run["document"]["document_id"])
    assert {row[1] for row in rows} == expected
    assert [row[0] for row in rows] == list(range(len(drafts)))
    types = [event["event_type"] for event in await read_events(api.postgres)]
    assert types.count("knowledge.kb.index_published") == 1
    assert "knowledge.task.queued" in types and "knowledge.task.succeeded" in types


async def test_repeated_ingestion_keeps_chunks_idempotent(api: ApiHarness) -> None:
    kb = await _kb(api)
    first = await ingest_and_run(api, kb["kb_id"], DocumentSpec("发布计划", CONTENT))
    before = await chunk_rows(api, first["document"]["document_id"])
    again = accepted_task(
        ingest(api.client, first["document"]["document_id"], Caller(key="ingest-again"))
    )
    assert again["task_id"] != first["task"]["task_id"]
    await run_worker(api, again["task_id"], owner="worker-2")
    after = await chunk_rows(api, first["document"]["document_id"])
    assert [tuple(row) for row in after] == [tuple(row) for row in before]
    assert_succeeded(read_task(api.client, again["task_id"]).json())
    published = api.client.get(
        f"{base()}/knowledge-bases/{kb['kb_id']}", headers=api_headers()
    ).json()
    assert published["published_index_revision"] == 1


async def test_interrupted_worker_only_inserts_missing_chunks(api: ApiHarness) -> None:
    kb = await _kb(api)
    first = await ingest_and_run(
        api, kb["kb_id"], DocumentSpec("长文档", "知识 片段 正文。\n\n" * 400)
    )
    complete = await chunk_rows(api, first["document"]["document_id"])
    assert len(complete) > KEPT_CHUNKS
    removed = await remove_chunks_from(api, first["document"]["document_id"], ordinal=KEPT_CHUNKS)
    assert removed == len(complete) - KEPT_CHUNKS
    resumed = accepted_task(
        ingest(api.client, first["document"]["document_id"], Caller(key="reindex-1"), reindex=True)
    )
    assert resumed["extensions"]["com.omniagent.ars/knowledge"]["index_revision"] == 1
    await run_worker(api, resumed["task_id"], owner="worker-3")
    final = await chunk_rows(api, first["document"]["document_id"])
    assert len(final) - KEPT_CHUNKS == len(complete) - KEPT_CHUNKS
    assert len(final) == len(complete)
    assert {row[1] for row in final} == {row[1] for row in complete}
    listing = list_chunks(api.client, first["document"]["document_id"])
    assert listing.status_code == HTTPStatus.OK
    assert [chunk["ordinal"] for chunk in listing.json()["chunks"]] == list(range(len(complete)))


async def test_invalid_encoding_fails_parse_stage_for_the_document(api: ApiHarness) -> None:
    kb = await _kb(api)
    content = b"\xff\xfe not utf-8"
    session = _create_session(api.client, kb["kb_id"], UploadSpec(content)).json()
    assert _put(session["upload"]["url"], content, "text/plain").status_code == HTTPStatus.OK
    document = _complete(api.client, session["upload_session_id"]).json()
    task = accepted_task(ingest(api.client, document["document_id"], Caller(key="ingest-bad")))
    await run_worker(api, task["task_id"], owner="worker-encoding")
    view = read_task(api.client, task["task_id"]).json()
    assert view["status"] == "failed"
    assert view["error"]["code"] == "document_encoding_unsupported"
    assert stage_status(view)["parse"] == "failed"
    assert view["extensions"]["com.omniagent.ars/knowledge"]["failed_documents"] == [
        {"document_id": document["document_id"], "error_code": "document_encoding_unsupported"}
    ]
    version = (await _versions(api, document["document_id"]))[0]
    assert version["parse_status"] == "failed"
    assert await chunk_rows(api, document["document_id"]) == []
    expect_problem(
        list_chunks(api.client, document["document_id"]), HTTPStatus.CONFLICT, "index_not_ready"
    )


async def test_retry_only_applies_to_failed_tasks(api: ApiHarness) -> None:
    kb = await _kb(api)
    run = await ingest_and_run(api, kb["kb_id"], DocumentSpec("发布计划", CONTENT))
    not_retryable = api.client.post(
        f"{base()}/knowledge/tasks/{run['task']['task_id']}:retry",
        headers=api_headers(idempotency_key="retry-1"),
    )
    expect_problem(not_retryable, HTTPStatus.CONFLICT, "task_not_retryable")
    missing = api.client.post(
        f"{base()}/knowledge/tasks/{ABSENT_TASK}:retry",
        headers=api_headers(idempotency_key="retry-2"),
    )
    expect_problem(missing, HTTPStatus.NOT_FOUND, "task_not_found")
    created = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("无对象", "正文"), Caller(key="doc-none")
    )
    assert created.status_code == HTTPStatus.CREATED, created.text
    document = created.json()
    task = accepted_task(ingest(api.client, document["document_id"], Caller(key="ingest-none")))
    await object_store(api.postgres).delete(key=await _object_key(api, document["document_id"]))
    await run_worker(api, task["task_id"], owner="worker-missing")
    failed = read_task(api.client, task["task_id"]).json()
    assert failed["status"] == "failed" and failed["error"]["code"] == "object_unavailable"
    retried = api.client.post(
        f"{base()}/knowledge/tasks/{task['task_id']}:retry",
        headers=api_headers(idempotency_key="retry-3"),
    )
    assert retried.status_code == HTTPStatus.ACCEPTED, retried.text
    retry_view = accepted_task(retried)
    assert retry_view["task_id"] != task["task_id"]
    assert retry_view["extensions"]["com.omniagent.ars/knowledge"]["document_ids"] == [
        document["document_id"]
    ]
    assert retry_view["status"] == "queued"
    # 同键重放返回同一新任务；Location 必须指向新任务而不是被重试的旧 failed 任务。
    replayed = api.client.post(
        f"{base()}/knowledge/tasks/{task['task_id']}:retry",
        headers=api_headers(idempotency_key="retry-3"),
    )
    assert replayed.status_code == HTTPStatus.ACCEPTED, replayed.text
    assert replayed.json()["task_id"] == retry_view["task_id"]
    assert replayed.headers["location"] == f"{base()}/knowledge/tasks/{retry_view['task_id']}"
