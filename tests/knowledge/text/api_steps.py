"""HTTP 辅助：所有入口证据都经 TestClient 发出；视图形状按集成规格断言。"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from knowledge.text.support import ALL_SCOPES, api_headers

from ars.contracts.schema import validate_contract

PREFIX = "/api/v1/callers"
CALLER_A = "caller-a"
CALLER_B = "caller-b"
PROBLEM_KEYS = {"type", "title", "status", "detail", "code", "request_id", "retryable"}
TASK_KEYS = {
    "task_id",
    "tenant_id",
    "caller_id",
    "domain",
    "operation",
    "status",
    "request_hash",
    "task_owner_identity_digest",
    "authz_context_hash",
    "attempt",
    "created_at",
    "updated_at",
    "deadline_at",
    "progress",
    "extensions",
}
POLL_INTERVAL_SECONDS = 0.05
POLL_DEADLINE_SECONDS = 10
DEFAULT_CHUNKING = {"max_chars": 1200, "overlap_chars": 0}
MAX_BASIS_POINTS = 10000
ROOT = Path(__file__).resolve().parents[3]
TASK_SCHEMA = ROOT / "contracts" / "common" / "task.schema.json"


@dataclass(frozen=True)
class Caller:
    """请求上下文：令牌 caller、可选 assertion 与幂等键；headers 可整体覆盖。"""

    caller_id: str = CALLER_A
    key: str | None = None
    headers: dict[str, str] | None = None
    scopes: tuple[str, ...] = tuple(sorted(ALL_SCOPES))
    assertion: str | None = None

    def headers_for(self, key: str | None = None) -> dict[str, str]:
        if self.headers is not None:
            return self.headers
        return api_headers(
            caller_id=self.caller_id,
            scopes=self.scopes,
            assertion=self.assertion,
            idempotency_key=key or self.key,
        )


@dataclass(frozen=True)
class KbSpec:
    name: str = "知识库"
    config: dict[str, Any] | None = None
    top_k: int = 10


@dataclass(frozen=True)
class DocumentSpec:
    title: str
    content: str
    mime_type: str = "text/plain"


def base(caller_id: str = CALLER_A) -> str:
    return f"{PREFIX}/{caller_id}"


def problem(response: Any) -> dict[str, Any]:
    body = response.json()
    assert response.headers["content-type"].startswith("application/problem+json")
    assert set(body) >= PROBLEM_KEYS, body
    assert body["status"] == response.status_code
    assert body["type"] == f"urn:ars:problem:{body['code']}"
    assert body["title"] and body["detail"]
    assert isinstance(body["retryable"], bool)
    assert body["request_id"]
    if response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY:
        assert isinstance(body.get("details", []), list)
    return body


def expect_problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body = problem(response)
    assert body["code"] == code, body
    return body


def index_config(**changes: Any) -> dict[str, Any]:
    return {
        "parser": "builtin-text-markdown",
        "parser_version": "1.0.0",
        "chunking": dict(DEFAULT_CHUNKING),
        "embedding_model": None,
        "filter_version": "acl-v1",
        **changes,
    }


def create_kb(client: TestClient, spec: KbSpec = KbSpec(), caller: Caller = Caller()) -> Any:
    return client.post(
        f"{base(caller.caller_id)}/knowledge-bases",
        headers=caller.headers_for(caller.key or "kb-1"),
        json={
            "name": spec.name,
            "retrieval": {"retrieval_mode": "fulltext", "default_top_k": spec.top_k},
            "index_config": spec.config or index_config(),
        },
    )


def create_text_document(
    client: TestClient,
    kb_id: UUID | str,
    spec: DocumentSpec,
    caller: Caller = Caller(),
) -> Any:
    return client.post(
        f"{base(caller.caller_id)}/knowledge-bases/{kb_id}/documents:text",
        headers=caller.headers_for(caller.key or f"doc-{uuid4().hex}"),
        json={"title": spec.title, "mime_type": spec.mime_type, "content": spec.content},
    )


def ingest(
    client: TestClient,
    document_id: UUID | str,
    caller: Caller = Caller(),
    *,
    reindex: bool = False,
) -> Any:
    action = "reindex" if reindex else "ingest"
    return client.post(
        f"{base(caller.caller_id)}/knowledge-documents/{document_id}:{action}",
        headers=caller.headers_for(caller.key or f"{action}-1"),
    )


def accepted_task(response: Any, caller: Caller = Caller()) -> dict[str, Any]:
    assert response.status_code == HTTPStatus.ACCEPTED, response.text
    body = response.json()
    assert set(body) >= TASK_KEYS, body
    validate_contract(body, json.loads(TASK_SCHEMA.read_text(encoding="utf-8")))
    assert body["domain"] == "knowledge"
    assert body["caller_id"] == caller.caller_id
    assert 0 <= body["progress"]["percent_basis_points"] <= MAX_BASIS_POINTS
    return body


def read_task(client: TestClient, task_id: UUID | str, caller: Caller = Caller()) -> Any:
    return client.get(
        f"{base(caller.caller_id)}/knowledge/tasks/{task_id}", headers=caller.headers_for()
    )


def wait_for_task(
    client: TestClient, task_id: UUID | str, caller: Caller = Caller()
) -> dict[str, Any]:
    """后台调度开启时轮询任务终态；有界等待，超时即失败。"""

    deadline = time.monotonic() + POLL_DEADLINE_SECONDS
    while time.monotonic() < deadline:
        response = read_task(client, task_id, caller)
        assert response.status_code == HTTPStatus.OK, response.text
        body = response.json()
        if body["status"] in ("succeeded", "failed"):
            return body
        time.sleep(POLL_INTERVAL_SECONDS)
    raise AssertionError(f"task {task_id} did not finish within {POLL_DEADLINE_SECONDS}s")


def query(
    client: TestClient,
    kb_ids: list[str],
    text: str,
    caller: Caller = Caller(),
    **changes: Any,
) -> Any:
    body: dict[str, Any] = {
        "kb_ids": kb_ids,
        "query": text,
        "filter": {"user": None, "agent": None, "session": None},
        "top_k": 10,
        "retrieval_mode": "fulltext",
        "score_threshold": 0.0,
        "index_revision": None,
        "rerank": False,
        **changes,
    }
    return client.post(
        f"{base(caller.caller_id)}/knowledge-retrieval:query",
        headers=caller.headers_for(),
        json=body,
    )


def hits(body: dict[str, Any]) -> list[dict[str, Any]]:
    return [hit for group in body["groups"] for hit in group["hits"]]


def list_chunks(
    client: TestClient,
    document_id: UUID | str,
    caller: Caller = Caller(),
    *,
    index_revision: int | None = None,
) -> Any:
    suffix = f"?index_revision={index_revision}" if index_revision is not None else ""
    return client.get(
        f"{base(caller.caller_id)}/knowledge-documents/{document_id}/chunks{suffix}",
        headers=caller.headers_for(),
    )


def read_chunk(client: TestClient, chunk_id: UUID | str, caller: Caller = Caller()) -> Any:
    return client.get(
        f"{base(caller.caller_id)}/knowledge-chunks/{chunk_id}", headers=caller.headers_for()
    )


def delete_document(client: TestClient, document_id: UUID | str, caller: Caller = Caller()) -> Any:
    return client.delete(
        f"{base(caller.caller_id)}/knowledge-documents/{document_id}",
        headers=caller.headers_for(caller.key or "delete-1"),
    )


def read_document(client: TestClient, document_id: UUID | str, caller: Caller = Caller()) -> Any:
    return client.get(
        f"{base(caller.caller_id)}/knowledge-documents/{document_id}", headers=caller.headers_for()
    )
