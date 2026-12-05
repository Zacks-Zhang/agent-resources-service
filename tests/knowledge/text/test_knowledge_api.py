"""北向 Knowledge API（真实 FastAPI 入口）：能力视图、知识库生命周期、索引版本、幂等与认证。"""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from knowledge.text.api_steps import (
    CALLER_B,
    Caller,
    KbSpec,
    base,
    create_kb,
    expect_problem,
    index_config,
)
from knowledge.text.harness import ApiHarness, HarnessOptions, build_api_harness
from knowledge.text.runtime import KnowledgePostgres
from knowledge.text.support import (
    HMAC_KEY,
    NOW,
    api_headers,
    api_token,
    count_rows,
    make_identity,
)

from ars.domains.knowledge.api import router
from ars.domains.mcp.api.auth import SCOPE_HEADER, CallerScopeAuthenticator

KB_KEYS = {
    "kb_id",
    "name",
    "provider_binding",
    "retrieval",
    "target_index_revision",
    "published_index_revision",
    "status",
    "revision",
    "cleanup_status",
    "created_at",
    "updated_at",
    "tombstoned_at",
}
CAPABILITY_KEYS = {
    "protocol_version",
    "provider_id",
    "provider_revision",
    "retrieval_modes",
    "supported_mime_types",
    "manual_chunk_management",
    "rerank",
    "vector_search",
    "max_top_k",
    "max_upload_bytes",
    "max_document_chars",
    "chunking",
    "kb",
}
CALLER_SCOPE = ("knowledge:caller",)
THIRD = 3
SECOND_REVISION = 2
PAGE_LIMIT = 2


def _created(client: Any, key: str = "kb-1") -> dict[str, Any]:
    response = create_kb(client, KbSpec(), Caller(key=key))
    assert response.status_code == HTTPStatus.CREATED, response.text
    return response.json()


def test_capabilities_are_frozen_and_bound_to_kb(api: ApiHarness) -> None:
    response = api.client.get(f"{base()}/knowledge-capabilities", headers=api_headers())
    assert response.status_code == HTTPStatus.OK
    body = response.json()
    assert set(body) == CAPABILITY_KEYS
    assert body["kb"] is None
    assert body["retrieval_modes"] == ["fulltext"]
    assert body["supported_mime_types"] == ["text/plain", "text/markdown"]
    assert body["manual_chunk_management"] is False
    assert body["rerank"] is False
    assert body["vector_search"] is False
    assert body["chunking"] == {"min_max_chars": 64, "max_max_chars": 8192}
    kb = _created(api.client)
    bound = api.client.get(
        f"{base()}/knowledge-bases/{kb['kb_id']}/capabilities", headers=api_headers()
    )
    assert bound.status_code == HTTPStatus.OK
    assert bound.json()["kb"] == {
        "kb_id": kb["kb_id"],
        "target_index_revision": 1,
        "published_index_revision": None,
    }


def test_create_knowledge_base_creates_index_revision_one(api: ApiHarness) -> None:
    body = _created(api.client)
    assert set(body) == KB_KEYS
    assert body["provider_binding"] == {
        "provider_id": "builtin-knowledge",
        "provider_revision": "1.0.0",
    }
    assert body["retrieval"] == {"retrieval_mode": "fulltext", "default_top_k": 10}
    assert body["target_index_revision"] == 1
    assert body["published_index_revision"] is None
    assert body["status"] == "active"
    assert body["revision"] == 1
    assert body["cleanup_status"] == "not_required"
    assert body["tombstoned_at"] is None
    assert body["created_at"] == "2026-12-05T12:00:00Z"
    revisions = api.client.get(
        f"{base()}/knowledge-bases/{body['kb_id']}/index-revisions", headers=api_headers()
    )
    assert revisions.status_code == HTTPStatus.OK
    listing = revisions.json()
    assert listing["kb_id"] == body["kb_id"]
    assert [item["index_revision"] for item in listing["index_revisions"]] == [1]
    assert listing["index_revisions"][0]["status"] == "building"
    assert listing["index_revisions"][0]["published_at"] is None
    assert listing["index_revisions"][0]["config"] == index_config()


def test_index_revision_conflict_and_target_advance(api: ApiHarness) -> None:
    kb = _created(api.client)
    same = api.client.post(
        f"{base()}/knowledge-bases/{kb['kb_id']}/index-revisions",
        headers=api_headers(idempotency_key="ir-1"),
        json={"index_config": index_config()},
    )
    expect_problem(same, HTTPStatus.CONFLICT, "index_revision_conflict")
    changed = api.client.post(
        f"{base()}/knowledge-bases/{kb['kb_id']}/index-revisions",
        headers=api_headers(idempotency_key="ir-2"),
        json={"index_config": index_config(chunking={"max_chars": 256, "overlap_chars": 16})},
    )
    assert changed.status_code == HTTPStatus.CREATED, changed.text
    assert changed.json()["index_revision"] == SECOND_REVISION
    assert changed.json()["status"] == "building"
    read = api.client.get(f"{base()}/knowledge-bases/{kb['kb_id']}", headers=api_headers())
    assert read.json()["target_index_revision"] == SECOND_REVISION
    assert read.json()["published_index_revision"] is None
    assert read.json()["revision"] == SECOND_REVISION


def test_patch_requires_current_revision(api: ApiHarness) -> None:
    kb = _created(api.client)
    patched = api.client.patch(
        f"{base()}/knowledge-bases/{kb['kb_id']}",
        headers=api_headers(idempotency_key="patch-1"),
        json={"expected_revision": 1, "name": "改名", "retrieval": None},
    )
    assert patched.status_code == HTTPStatus.OK, patched.text
    assert patched.json()["name"] == "改名"
    assert patched.json()["revision"] == SECOND_REVISION
    stale = api.client.patch(
        f"{base()}/knowledge-bases/{kb['kb_id']}",
        headers=api_headers(idempotency_key="patch-2"),
        json={"expected_revision": 1, "name": "再次改名", "retrieval": None},
    )
    expect_problem(stale, HTTPStatus.CONFLICT, "revision_conflict")
    empty = api.client.patch(
        f"{base()}/knowledge-bases/{kb['kb_id']}",
        headers=api_headers(idempotency_key="patch-3"),
        json={"expected_revision": 2, "name": None, "retrieval": None},
    )
    assert empty.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


def test_list_is_keyset_paginated_and_cursor_is_context_bound(api: ApiHarness) -> None:
    ids = [_created(api.client, key=f"kb-{index}")["kb_id"] for index in range(THIRD)]
    page = api.client.get(f"{base()}/knowledge-bases?limit=2", headers=api_headers())
    assert page.status_code == HTTPStatus.OK
    first = page.json()
    assert [item["kb_id"] for item in first["items"]] == sorted(ids)[:2]
    assert first["next_cursor"]
    second = api.client.get(
        f"{base()}/knowledge-bases?limit=2&cursor={first['next_cursor']}", headers=api_headers()
    )
    assert second.json()["items"][0]["kb_id"] == sorted(ids)[2]
    assert second.json()["next_cursor"] is None
    foreign = api.client.get(
        f"{base(CALLER_B)}/knowledge-bases?limit=2&cursor={first['next_cursor']}",
        headers=api_headers(caller_id=CALLER_B),
    )
    expect_problem(foreign, HTTPStatus.BAD_REQUEST, "invalid_cursor")
    malformed = api.client.get(
        f"{base()}/knowledge-bases?cursor=not-a-cursor", headers=api_headers()
    )
    expect_problem(malformed, HTTPStatus.BAD_REQUEST, "invalid_cursor")


def test_mutations_are_idempotent_per_key(api: ApiHarness) -> None:
    first = create_kb(api.client, KbSpec(), Caller(key="same"))
    replay = create_kb(api.client, KbSpec(), Caller(key="same"))
    assert first.status_code == replay.status_code == HTTPStatus.CREATED
    assert replay.json() == first.json()
    conflict = create_kb(api.client, KbSpec(name="另一个"), Caller(key="same"))
    expect_problem(conflict, HTTPStatus.CONFLICT, "idempotency_key_conflict")
    missing = api.client.post(
        f"{base()}/knowledge-bases", headers=api_headers(), json={"name": "x"}
    )
    expect_problem(missing, HTTPStatus.BAD_REQUEST, "idempotency_key_required")
    malformed = create_kb(
        api.client, KbSpec(), Caller(headers={**api_headers(), "Idempotency-Key": "bad key"})
    )
    assert malformed.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


@pytest.mark.asyncio
async def test_delete_empty_knowledge_base_is_confirmed_without_cleanup_task(
    api: ApiHarness,
) -> None:
    """空库没有可清理对象：tombstone 后 cleanup_status=confirmed，且不创建空任务的 cleanup。"""

    kb = _created(api.client)
    documents = api.client.get(
        f"{base()}/knowledge-bases/{kb['kb_id']}/documents?limit=10", headers=api_headers()
    ).json()
    assert documents["items"] == []
    deleted = api.client.delete(
        f"{base()}/knowledge-bases/{kb['kb_id']}", headers=api_headers(idempotency_key="del-1")
    )
    assert deleted.status_code == HTTPStatus.OK, deleted.text
    body = deleted.json()
    assert body["status"] == "deleted"
    assert body["cleanup_status"] == "confirmed"
    assert body["tombstoned_at"] == "2026-12-05T12:00:00Z"
    assert await count_rows(api.postgres, "knowledge_tasks") == 0
    replay = api.client.delete(
        f"{base()}/knowledge-bases/{kb['kb_id']}", headers=api_headers(idempotency_key="del-1")
    )
    assert replay.json() == body
    read = api.client.get(f"{base()}/knowledge-bases/{kb['kb_id']}", headers=api_headers())
    assert read.status_code == HTTPStatus.OK
    assert read.json()["status"] == "deleted"


def test_authentication_and_scope_are_enforced(api: ApiHarness) -> None:
    missing = api.client.get(f"{base()}/knowledge-capabilities")
    expect_problem(missing, HTTPStatus.UNAUTHORIZED, "authentication_required")
    tampered = api.client.get(
        f"{base()}/knowledge-capabilities", headers={SCOPE_HEADER: api_token()[:-4] + "AAAA"}
    )
    expect_problem(tampered, HTTPStatus.UNAUTHORIZED, "authentication_required")
    expired = api.client.get(
        f"{base()}/knowledge-capabilities",
        headers={SCOPE_HEADER: api_token(expires_at=NOW - timedelta(seconds=1))},
    )
    expect_problem(expired, HTTPStatus.UNAUTHORIZED, "authentication_required")
    unrelated = api.client.get(
        f"{base()}/knowledge-capabilities", headers=api_headers(scopes=("mcp:caller",))
    )
    expect_problem(unrelated, HTTPStatus.FORBIDDEN, "permission_denied")
    caller_only = create_kb(api.client, KbSpec(), Caller(scopes=CALLER_SCOPE, key="kb-c"))
    expect_problem(caller_only, HTTPStatus.FORBIDDEN, "permission_denied")
    mismatch = api.client.get(f"{base(CALLER_B)}/knowledge-capabilities", headers=api_headers())
    expect_problem(mismatch, HTTPStatus.NOT_FOUND, "caller_scope_mismatch")


def test_missing_services_container_is_unavailable() -> None:
    app = FastAPI()
    app.include_router(router)
    app.state.knowledge_caller_scope_authenticator = CallerScopeAuthenticator(
        key=HMAC_KEY, clock=lambda: NOW
    )
    with TestClient(app) as client:
        response = client.get(f"{base()}/knowledge-capabilities", headers=api_headers())
    expect_problem(response, HTTPStatus.SERVICE_UNAVAILABLE, "knowledge_unavailable")


def test_assertion_without_verifier_is_unavailable(knowledge_postgres: KnowledgePostgres) -> None:
    identity = make_identity()
    harness = build_api_harness(
        knowledge_postgres, HarnessOptions(identity=identity, with_verifier=False)
    )
    harness.services.actor_verifier = None
    with harness.client:
        response = harness.client.get(
            f"{base()}/knowledge-capabilities",
            headers=api_headers(assertion=identity.assertion),
        )
    expect_problem(response, HTTPStatus.SERVICE_UNAVAILABLE, "actor_verification_unavailable")
