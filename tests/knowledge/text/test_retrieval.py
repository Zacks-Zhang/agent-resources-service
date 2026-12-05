"""全文检索（真实 FastAPI 入口 + PostgreSQL FTS）：引用定位、ACL 下推、index_revision 与能力。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.api_steps import (
    CALLER_B,
    Caller,
    DocumentSpec,
    accepted_task,
    base,
    create_kb,
    create_text_document,
    expect_problem,
    hits,
    index_config,
    ingest,
    list_chunks,
    query,
    read_chunk,
    read_document,
)
from knowledge.text.harness import ApiHarness, HarnessOptions, build_api_harness
from knowledge.text.support import IDP, api_headers, other_actor, query_rows
from knowledge.text.worker_steps import run_worker

pytestmark = pytest.mark.asyncio

NEEDLE = "发布计划"
CONTENT = f"{NEEDLE} 的第一段说明全文检索；第二段说明引用定位与 ACL。"
HIT_KEYS = {
    "chunk_id",
    "document_id",
    "version_id",
    "version",
    "ordinal",
    "text",
    "score",
    "structure_path",
    "start_offset",
    "end_offset",
    "token_count",
    "citation_uri",
    "document",
}
USER_A = {"issuer": IDP, "subject": "user-a"}
USER_B = {"issuer": IDP, "subject": "user-b"}
ABSENT_REVISION = 999
UNPUBLISHED_REVISION = 2
MAX_TOP_K = 100
DEFAULT_CALLER = Caller()


async def _published_document(
    api: ApiHarness, *, caller: Caller = DEFAULT_CALLER
) -> dict[str, Any]:
    kb = create_kb(api.client, caller=caller).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("季度发布计划", CONTENT), caller
    ).json()
    task = accepted_task(ingest(api.client, document["document_id"], caller))
    await run_worker(api, task["task_id"], owner="worker-retrieval")
    return {"kb": kb, "document": document}


async def test_query_returns_hits_with_citation_and_published_revision(api: ApiHarness) -> None:
    seeded = await _published_document(api)
    response = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE)
    assert response.status_code == HTTPStatus.OK, response.text
    body = response.json()
    assert body["retrieval_mode"] == "fulltext"
    assert body["score_kind"] == "ts_rank_cd"
    assert UUID(body["retrieval_record_id"])
    assert body["provider_diagnostics"] == {
        "provider_id": "builtin-knowledge",
        "plan": "fts_pushdown",
        "statement_timeout_ms": 3000,
        "second_check": "passed",
    }
    assert len(body["groups"]) == 1
    group = body["groups"][0]
    assert group["kb_id"] == seeded["kb"]["kb_id"]
    assert group["index_revision"] == 1
    found = hits(body)
    assert len(found) == 1
    hit = found[0]
    assert set(hit) == HIT_KEYS
    assert hit["document_id"] == seeded["document"]["document_id"]
    assert hit["version"] == 1
    assert NEEDLE in hit["text"]
    assert 0 < hit["score"] <= 1
    assert hit["document"]["title"] == "季度发布计划"
    assert hit["document"]["version_digest"].startswith("sha256:")
    assert hit["citation_uri"] == (
        f"urn:ars:knowledge:chunk:{seeded['kb']['kb_id']}:{hit['document_id']}:"
        f"{hit['version']}:{hit['chunk_id']}:{group['index_revision']}"
    )
    chunk = read_chunk(api.client, hit["chunk_id"])
    assert chunk.status_code == HTTPStatus.OK
    assert chunk.json()["content"] == hit["text"]
    assert chunk.json()["citation_uri"] == hit["citation_uri"]
    published = api.client.get(
        f"{base()}/knowledge-bases/{seeded['kb']['kb_id']}", headers=api_headers()
    ).json()
    assert group["index_revision"] == published["published_index_revision"]
    rows = await query_rows(
        api.postgres,
        "SELECT query_digest, query_length, hits::text, index_revisions::text "
        "FROM knowledge.retrieval_records",
    )
    assert len(rows) == 1
    assert NEEDLE not in rows[0][2] and CONTENT not in rows[0][2]
    assert rows[0][1] == len(NEEDLE)
    assert str(UUID(body["retrieval_record_id"]))


async def test_acl_is_pushed_down_and_callers_are_indistinguishable(api: ApiHarness) -> None:
    actor = Caller(assertion=api.identity.assertion)
    seeded = await _published_document(api, caller=actor)
    document_id = seeded["document"]["document_id"]
    chunk_id = list_chunks(api.client, document_id, caller=actor).json()["chunks"][0]["chunk_id"]
    invisible = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE)
    assert invisible.status_code == HTTPStatus.OK
    assert hits(invisible.json()) == []
    narrowed = query(
        api.client,
        [seeded["kb"]["kb_id"]],
        NEEDLE,
        actor,
        filter={"user": USER_A, "agent": None, "session": None},
    )
    assert len(hits(narrowed.json())) == 1
    widened = query(
        api.client,
        [seeded["kb"]["kb_id"]],
        NEEDLE,
        actor,
        filter={"user": USER_B, "agent": None, "session": None},
    )
    expect_problem(widened, HTTPStatus.FORBIDDEN, "scope_violation")
    other_user = _harness_for(api, user_subject="user-b")
    with other_user.client:
        viewer = Caller(assertion=other_user.identity.assertion)
        expect_problem(
            read_document(other_user.client, document_id, viewer),
            HTTPStatus.NOT_FOUND,
            "document_not_found",
        )
        expect_problem(
            read_chunk(other_user.client, chunk_id, viewer), HTTPStatus.NOT_FOUND, "chunk_not_found"
        )
    foreign_harness = _harness_for(api, caller_id=CALLER_B)
    foreign = Caller(caller_id=CALLER_B, assertion=foreign_harness.identity.assertion)
    with foreign_harness.client:
        create_kb(foreign_harness.client, caller=foreign)
        expect_problem(
            read_document(foreign_harness.client, document_id, foreign),
            HTTPStatus.NOT_FOUND,
            "document_not_found",
        )
        expect_problem(
            read_chunk(foreign_harness.client, chunk_id, foreign),
            HTTPStatus.NOT_FOUND,
            "chunk_not_found",
        )
        expect_problem(
            query(foreign_harness.client, [seeded["kb"]["kb_id"]], NEEDLE, foreign),
            HTTPStatus.NOT_FOUND,
            "knowledge_base_not_found",
        )


def _harness_for(api: ApiHarness, **changes: Any) -> ApiHarness:
    """同一 caller 下另一个已验证 actor（或另一个 caller）的独立入口。"""

    return build_api_harness(
        api.postgres,
        HarnessOptions(identity=other_actor(api.identity, **changes), clock=api.clock),
    )


async def test_index_revision_must_be_the_published_one(api: ApiHarness) -> None:
    seeded = await _published_document(api)
    kb_id = seeded["kb"]["kb_id"]
    building = api.client.post(
        f"{base()}/knowledge-bases/{kb_id}/index-revisions",
        headers=api_headers(idempotency_key="ir-2"),
        json={"index_config": index_config(chunking={"max_chars": 256, "overlap_chars": 16})},
    )
    assert building.status_code == HTTPStatus.CREATED, building.text
    unpublished = query(api.client, [kb_id], NEEDLE, index_revision=UNPUBLISHED_REVISION)
    expect_problem(unpublished, HTTPStatus.CONFLICT, "index_not_ready")
    missing = query(api.client, [kb_id], NEEDLE, index_revision=ABSENT_REVISION)
    expect_problem(missing, HTTPStatus.NOT_FOUND, "index_revision_not_found")
    exact = query(api.client, [kb_id], NEEDLE, index_revision=1)
    assert exact.status_code == HTTPStatus.OK
    assert exact.json()["groups"][0]["index_revision"] == 1


async def test_unpublished_knowledge_base_is_not_ready(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    response = query(api.client, [kb["kb_id"]], NEEDLE)
    expect_problem(response, HTTPStatus.CONFLICT, "index_not_ready")
    assert response.json()["retryable"] is True


async def test_rerank_and_other_modes_are_capability_errors(api: ApiHarness) -> None:
    seeded = await _published_document(api)
    rerank = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE, rerank=True)
    expect_problem(rerank, HTTPStatus.UNPROCESSABLE_ENTITY, "capability_unsupported")
    hybrid = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE, retrieval_mode="hybrid")
    expect_problem(hybrid, HTTPStatus.UNPROCESSABLE_ENTITY, "capability_unsupported")
    patch = api.client.patch(
        f"{base()}/knowledge-chunks/{UUID(int=1)}",
        headers=api_headers(idempotency_key="patch-chunk"),
        json={"content": "x"},
    )
    expect_problem(patch, HTTPStatus.UNPROCESSABLE_ENTITY, "capability_unsupported")


async def test_score_threshold_and_top_k_bound_results(api: ApiHarness) -> None:
    seeded = await _published_document(api)
    everything = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE, score_threshold=0.0)
    assert len(hits(everything.json())) == 1
    nothing = query(api.client, [seeded["kb"]["kb_id"]], "完全不相关的词", score_threshold=0.5)
    assert hits(nothing.json()) == []
    bounded = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE, top_k=1)
    assert len(hits(bounded.json())) <= 1
    too_many = query(api.client, [seeded["kb"]["kb_id"]], NEEDLE, top_k=MAX_TOP_K + 1)
    assert too_many.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    blank = query(api.client, [seeded["kb"]["kb_id"]], "   ")
    assert blank.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
