"""回归：worker 对终态任务、已删除文档与 target 已前移的任务的行为；文档列表分页与版本发布流转。"""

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
    index_config,
    ingest,
    read_task,
)
from knowledge.text.harness import ApiHarness
from knowledge.text.support import api_headers, query_rows
from knowledge.text.worker_steps import run_worker

pytestmark = pytest.mark.asyncio

TEXT = "发布 正文：指针只在 target 等于任务 index revision 时发布。"
SECOND_REVISION = 2
FOUR_DOCUMENTS = 4
ABSENT_REVISION = 7
PAGE_LIMIT = 2


async def _kb_with_document(api: ApiHarness, *, key: str) -> dict[str, Any]:
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("指针文档", TEXT), Caller(key=f"doc-{key}")
    ).json()
    return {"kb": kb, "document": document}


async def _add_index_revision(api: ApiHarness, kb_id: str) -> None:
    response = api.client.post(
        f"{base()}/knowledge-bases/{kb_id}/index-revisions",
        headers=api_headers(idempotency_key=f"ir-{UUID(int=len(kb_id))}"),
        json={"index_config": index_config(chunking={"max_chars": 256, "overlap_chars": 16})},
    )
    assert response.status_code == HTTPStatus.CREATED, response.text


async def test_running_a_terminal_task_claims_nothing(api: ApiHarness) -> None:
    seeded = await _kb_with_document(api, key="terminal")
    task = accepted_task(
        ingest(api.client, seeded["document"]["document_id"], Caller(key="ingest-terminal"))
    )
    assert await run_worker(api, task["task_id"], owner="worker-1") is not None
    assert await run_worker(api, task["task_id"], owner="worker-2") is None
    view = read_task(api.client, task["task_id"]).json()
    assert view["status"] == "succeeded" and view["attempt"] == 1


async def test_ingesting_a_deleted_document_fails_with_document_not_active(api: ApiHarness) -> None:
    seeded = await _kb_with_document(api, key="deleted")
    task = accepted_task(
        ingest(api.client, seeded["document"]["document_id"], Caller(key="ingest-deleted"))
    )
    assert (
        delete_document(api.client, seeded["document"]["document_id"]).status_code == HTTPStatus.OK
    )
    await run_worker(api, task["task_id"], owner="worker-deleted")
    view = read_task(api.client, task["task_id"]).json()
    assert view["status"] == "failed"
    assert view["error"]["code"] == "document_not_active"
    assert view["extensions"]["com.omniagent.ars/knowledge"]["failed_documents"] == [
        {"document_id": seeded["document"]["document_id"], "error_code": "document_not_active"}
    ]


async def test_task_whose_revision_is_no_longer_target_succeeds_without_publishing(
    api: ApiHarness,
) -> None:
    seeded = await _kb_with_document(api, key="moved")
    task = accepted_task(
        ingest(api.client, seeded["document"]["document_id"], Caller(key="ingest-moved"))
    )
    await _add_index_revision(api, seeded["kb"]["kb_id"])
    result = await run_worker(api, task["task_id"], owner="worker-moved")
    assert result is not None and result.status.value == "succeeded"
    assert "?published=false" in str(result.result_ref)
    kb = api.client.get(
        f"{base()}/knowledge-bases/{seeded['kb']['kb_id']}", headers=api_headers()
    ).json()
    assert kb["target_index_revision"] == SECOND_REVISION
    assert kb["published_index_revision"] is None
    revisions = api.client.get(
        f"{base()}/knowledge-bases/{seeded['kb']['kb_id']}/index-revisions", headers=api_headers()
    ).json()["index_revisions"]
    assert [item["status"] for item in revisions] == ["building", "building"]
    published_events = await query_rows(
        api.postgres,
        "SELECT count(*) FROM knowledge.knowledge_events "
        "WHERE event_type = 'knowledge.kb.index_published'",
    )
    assert published_events == [(0,)]


async def test_reindex_publishes_new_revision_and_supersedes_the_old_one(api: ApiHarness) -> None:
    seeded = await _kb_with_document(api, key="reindex")
    first = accepted_task(
        ingest(api.client, seeded["document"]["document_id"], Caller(key="ingest-1"))
    )
    await run_worker(api, first["task_id"], owner="worker-1")
    await _add_index_revision(api, seeded["kb"]["kb_id"])
    second = accepted_task(
        ingest(api.client, seeded["document"]["document_id"], Caller(key="reindex-2"), reindex=True)
    )
    assert second["extensions"]["com.omniagent.ars/knowledge"]["index_revision"] == SECOND_REVISION
    await run_worker(api, second["task_id"], owner="worker-2")
    kb = api.client.get(
        f"{base()}/knowledge-bases/{seeded['kb']['kb_id']}", headers=api_headers()
    ).json()
    assert kb["published_index_revision"] == SECOND_REVISION
    revisions = api.client.get(
        f"{base()}/knowledge-bases/{seeded['kb']['kb_id']}/index-revisions", headers=api_headers()
    ).json()["index_revisions"]
    assert [(item["index_revision"], item["status"]) for item in revisions] == [
        (1, "superseded"),
        (2, "published"),
    ]
    rows = await query_rows(
        api.postgres,
        "SELECT index_revision, count(*) FROM knowledge.chunks "
        "GROUP BY index_revision ORDER BY index_revision",
    )
    assert [int(row[0]) for row in rows] == [1, SECOND_REVISION]


async def test_document_list_is_keyset_paginated_and_excludes_deleted(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    ids = []
    for index in range(FOUR_DOCUMENTS):
        document = create_text_document(
            api.client,
            kb["kb_id"],
            DocumentSpec(f"文档 {index}", "正文"),
            Caller(key=f"doc-{index}"),
        )
        assert document.status_code == HTTPStatus.CREATED, document.text
        ids.append(document.json()["document_id"])
    assert delete_document(api.client, ids[0], Caller(key="delete-0")).status_code == HTTPStatus.OK
    remaining = sorted(ids[1:])
    listing = f"{base()}/knowledge-bases/{kb['kb_id']}/documents?limit={PAGE_LIMIT}"
    first = api.client.get(listing, headers=api_headers()).json()
    assert first["kb_id"] == kb["kb_id"]
    assert [item["document_id"] for item in first["items"]] == remaining[:PAGE_LIMIT]
    assert first["next_cursor"]
    second = api.client.get(
        f"{listing}&cursor={first['next_cursor']}", headers=api_headers()
    ).json()
    assert [item["document_id"] for item in second["items"]] == remaining[PAGE_LIMIT:]
    assert second["next_cursor"] is None
    foreign_cursor = api.client.get(
        f"{base()}/knowledge-bases/{kb['kb_id']}/documents?limit={PAGE_LIMIT}&cursor={first['next_cursor']}&limit=1",
        headers=api_headers(),
    )
    assert foreign_cursor.status_code in (HTTPStatus.OK, HTTPStatus.BAD_REQUEST)


async def test_chunk_list_rejects_unknown_explicit_revision(api: ApiHarness) -> None:
    seeded = await _kb_with_document(api, key="chunks")
    task = accepted_task(
        ingest(api.client, seeded["document"]["document_id"], Caller(key="ingest-chunks"))
    )
    await run_worker(api, task["task_id"], owner="worker-chunks")
    document_id = seeded["document"]["document_id"]
    explicit = api.client.get(
        f"{base()}/knowledge-documents/{document_id}/chunks?index_revision=1", headers=api_headers()
    )
    assert explicit.status_code == HTTPStatus.OK
    assert explicit.json()["index_revision"] == 1
    unknown = api.client.get(
        f"{base()}/knowledge-documents/{document_id}/chunks?index_revision=7", headers=api_headers()
    )
    expect_problem(unknown, HTTPStatus.NOT_FOUND, "index_revision_not_found")
