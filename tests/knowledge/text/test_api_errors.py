"""API 错误分类与请求校验（真实入口）：extra=forbid、边界值、404 码、未受信 assertion 与脱敏。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.api_steps import (
    CALLER_B,
    Caller,
    DocumentSpec,
    base,
    create_kb,
    create_text_document,
    delete_document,
    expect_problem,
    hits,
    index_config,
    ingest,
    list_chunks,
    query,
    read_chunk,
    read_document,
)
from knowledge.text.harness import ApiHarness
from knowledge.text.support import api_headers, make_identity
from knowledge.text.worker_steps import run_worker

pytestmark = pytest.mark.asyncio

ABSENT = UUID(int=404)
CALLER_ONLY = ("knowledge:caller",)
MAX_CHARS = 8192
OVERSIZED_CHUNKING = MAX_CHARS + 1
SECRET_MARKER = "s3cr3t-marker"


def _post(
    client: Any,
    path: str,
    body: dict[str, Any],
    *,
    key: str = "k",
    headers: dict[str, str] | None = None,
) -> Any:
    return client.post(
        f"{base()}{path}", headers=headers or api_headers(idempotency_key=key), json=body
    )


async def test_request_models_forbid_extra_fields_and_redact_inputs(api: ApiHarness) -> None:
    response = _post(
        api.client,
        "/knowledge-bases",
        {
            "name": "知识库",
            "retrieval": {"retrieval_mode": "fulltext", "default_top_k": 10},
            "index_config": index_config(),
            "object_key": SECRET_MARKER,
        },
    )
    body = expect_problem(response, HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_request")
    assert isinstance(body["details"], list) and body["details"]
    assert all(set(detail) <= {"code", "message", "field"} for detail in body["details"])
    assert SECRET_MARKER not in response.text
    assert body["request_id"]
    echoed = api.client.post(
        f"{base()}/knowledge-bases",
        headers={**api_headers(idempotency_key="k-echo"), "X-Request-Id": "req-42"},
        json={
            "name": "知识库",
            "retrieval": {"retrieval_mode": "fulltext", "default_top_k": 10},
            "index_config": index_config(),
            "surprise": 1,
        },
    )
    assert (
        expect_problem(echoed, HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_request")["request_id"]
        == "req-42"
    )


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        (
            {
                "index_config": index_config(
                    chunking={"max_chars": OVERSIZED_CHUNKING, "overlap_chars": 0}
                )
            },
            "invalid_request",
        ),
        (
            {"index_config": index_config(chunking={"max_chars": 100, "overlap_chars": 60})},
            "invalid_request",
        ),
        ({"index_config": index_config(filter_version="acl-v2")}, "invalid_request"),
        ({"index_config": index_config(parser="external")}, "invalid_request"),
        (
            {"retrieval": {"retrieval_mode": "hybrid", "default_top_k": 10}},
            "capability_unsupported",
        ),
        ({"retrieval": {"retrieval_mode": "fulltext", "default_top_k": 101}}, "invalid_request"),
        ({"name": "   "}, "invalid_request"),
    ],
)
async def test_knowledge_base_validation_errors(
    api: ApiHarness, changes: dict[str, Any], code: str
) -> None:
    body: dict[str, Any] = {
        "name": "知识库",
        "retrieval": {"retrieval_mode": "fulltext", "default_top_k": 10},
        "index_config": index_config(),
    }
    response = _post(
        api.client,
        "/knowledge-bases",
        {**body, **changes},
        key=f"k-{abs(hash(str(changes))) % 1000}",
    )
    expect_problem(response, HTTPStatus.UNPROCESSABLE_ENTITY, code)


async def test_text_document_validation_errors(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    path = f"/knowledge-bases/{kb['kb_id']}/documents:text"
    nul = _post(
        api.client,
        path,
        {"title": "t", "mime_type": "text/plain", "content": "a\x00b"},
        key="doc-nul",
    )
    expect_problem(nul, HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_request")
    blank = _post(
        api.client, path, {"title": "t", "mime_type": "text/plain", "content": ""}, key="doc-blank"
    )
    expect_problem(blank, HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_request")
    pdf = _post(
        api.client,
        path,
        {"title": "t", "mime_type": "application/pdf", "content": "%PDF"},
        key="doc-pdf",
    )
    expect_problem(pdf, HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_request")
    extra = _post(
        api.client,
        path,
        {"title": "t", "mime_type": "text/plain", "content": "x", "object_key": "k"},
        key="doc-extra",
    )
    expect_problem(extra, HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_request")
    assert await _ingest(api, kb, DocumentSpec("有效", "有效 正文"))


async def _ingest(api: ApiHarness, kb: dict[str, Any], spec: DocumentSpec) -> bool:
    document = create_text_document(api.client, kb["kb_id"], spec, Caller(key="doc-ok")).json()
    task = ingest(api.client, document["document_id"], Caller(key="ingest-ok"))
    await run_worker(api, task.json()["task_id"], owner="worker-ok")
    return True


async def test_unknown_resources_use_stable_not_found_codes(api: ApiHarness) -> None:
    expect_problem(
        api.client.get(f"{base()}/knowledge-bases/{ABSENT}", headers=api_headers()),
        HTTPStatus.NOT_FOUND,
        "knowledge_base_not_found",
    )
    expect_problem(read_document(api.client, ABSENT), HTTPStatus.NOT_FOUND, "document_not_found")
    expect_problem(read_chunk(api.client, ABSENT), HTTPStatus.NOT_FOUND, "chunk_not_found")
    expect_problem(
        api.client.get(f"{base()}/knowledge/tasks/{ABSENT}", headers=api_headers()),
        HTTPStatus.NOT_FOUND,
        "task_not_found",
    )
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("t", "正文"), Caller(key="d")
    ).json()
    expect_problem(
        api.client.get(
            f"{base()}/knowledge-documents/{document['document_id']}/versions/2:download",
            headers=api_headers(),
        ),
        HTTPStatus.NOT_FOUND,
        "document_version_not_found",
    )
    foreign = Caller(caller_id=CALLER_B)
    expect_problem(
        api.client.get(
            f"{base(CALLER_B)}/knowledge-documents/{document['document_id']}",
            headers=foreign.headers_for(),
        ),
        HTTPStatus.NOT_FOUND,
        "document_not_found",
    )


async def test_untrusted_assertion_is_authentication_required(api: ApiHarness) -> None:
    stranger = make_identity()
    response = api.client.get(
        f"{base()}/knowledge-capabilities", headers=api_headers(assertion=stranger.assertion)
    )
    expect_problem(response, HTTPStatus.UNAUTHORIZED, "authentication_required")


async def test_deleted_document_reads_are_indistinguishable_from_absent(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("t", "正文"), Caller(key="d")
    ).json()
    task = ingest(api.client, document["document_id"], Caller(key="i"))
    await run_worker(api, task.json()["task_id"], owner="worker")
    chunk_id = list_chunks(api.client, document["document_id"]).json()["chunks"][0]["chunk_id"]
    assert delete_document(api.client, document["document_id"]).status_code == HTTPStatus.OK
    expect_problem(
        read_document(api.client, document["document_id"]),
        HTTPStatus.NOT_FOUND,
        "document_not_found",
    )
    expect_problem(read_chunk(api.client, chunk_id), HTTPStatus.NOT_FOUND, "chunk_not_found")
    expect_problem(
        list_chunks(api.client, document["document_id"]), HTTPStatus.NOT_FOUND, "document_not_found"
    )
    expect_problem(
        api.client.get(
            f"{base()}/knowledge-documents/{document['document_id']}/versions",
            headers=api_headers(),
        ),
        HTTPStatus.NOT_FOUND,
        "document_not_found",
    )
    assert hits(query(api.client, [kb["kb_id"]], "正文").json()) == []


async def test_caller_only_token_cannot_delete(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    document = create_text_document(
        api.client, kb["kb_id"], DocumentSpec("t", "正文"), Caller(key="d")
    ).json()
    response = delete_document(
        api.client, document["document_id"], Caller(scopes=CALLER_ONLY, key="del")
    )
    expect_problem(response, HTTPStatus.FORBIDDEN, "permission_denied")
