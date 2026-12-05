"""上传会话（真实 FastAPI + MinIO）：短期单用途预签名 URL、完成校验、过期与跨 caller。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import timedelta
from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from knowledge.text.api_steps import CALLER_B, Caller, base, create_kb, expect_problem
from knowledge.text.harness import ApiHarness
from knowledge.text.support import api_headers

UPLOAD_KEYS = {"upload_session_id", "kb_id", "document_id", "upload", "declared", "status"}
PRESIGNED_TTL_SECONDS = 600
URL_EXPIRY = "2026-12-05T12:10:00Z"
SESSION_LIFETIME = timedelta(minutes=15)
DECLARED = "季度发布计划".encode()
MAX_UPLOAD_BYTES = 8_388_608
DEFAULT_CALLER = Caller()


def _digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


@dataclass(frozen=True)
class UploadSpec:
    """上传声明：content 用于计算 digest；byte_size 可单独声明以构造大小不符。"""

    content: bytes
    mime: str = "text/plain"
    byte_size: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.content) if self.byte_size is None else self.byte_size


def _create_session(
    client: Any, kb_id: str, spec: UploadSpec, caller: Caller = DEFAULT_CALLER
) -> Any:
    body: dict[str, Any] = {
        "title": "上传文档",
        "mime_type": spec.mime,
        "byte_size": spec.size,
        "digest": _digest(spec.content),
    }
    return client.post(
        f"{base(caller.caller_id)}/knowledge-bases/{kb_id}/upload-sessions",
        headers=caller.headers_for(caller.key or "upload-1"),
        json={**body, **spec.extra},
    )


def _put(url: str, content: bytes, mime: str) -> httpx.Response:
    with httpx.Client(trust_env=False, timeout=10.0) as client:
        return client.put(url, content=content, headers={"Content-Type": mime})


def _complete(
    client: Any, session_id: str, caller: Caller = DEFAULT_CALLER, key: str = "complete-1"
) -> Any:
    return client.post(
        f"{base(caller.caller_id)}/knowledge-upload-sessions/{session_id}:complete",
        headers=caller.headers_for(caller.key or key),
    )


def test_upload_session_issues_short_lived_single_purpose_put_url(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    response = _create_session(api.client, kb["kb_id"], UploadSpec(DECLARED))
    assert response.status_code == HTTPStatus.CREATED, response.text
    body = response.json()
    assert set(body) == UPLOAD_KEYS
    assert body["kb_id"] == kb["kb_id"]
    assert body["status"] == "open"
    assert body["declared"] == {
        "byte_size": len(DECLARED),
        "digest": _digest(DECLARED),
        "mime_type": "text/plain",
    }
    upload = body["upload"]
    assert upload["method"] == "PUT"
    assert upload["headers"] == {"Content-Type": "text/plain"}
    assert upload["expires_at"] == URL_EXPIRY
    query = parse_qs(urlsplit(upload["url"]).query)
    assert query["X-Amz-Expires"] == [str(PRESIGNED_TTL_SECONDS)]
    assert query["X-Amz-SignedHeaders"] == ["host"]
    assert query["X-Amz-Date"] and query["X-Amz-Signature"]
    assert "object_key" not in response.text


def test_presigned_url_accepts_put_and_completion_creates_document(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    content = "# 上传的 Markdown\n\n正文".encode()
    session = _create_session(api.client, kb["kb_id"], UploadSpec(content, "text/markdown"))
    assert session.status_code == HTTPStatus.CREATED, session.text
    view = session.json()
    put = _put(view["upload"]["url"], content, "text/markdown")
    assert put.status_code == HTTPStatus.OK, put.text
    completed = _complete(api.client, view["upload_session_id"])
    assert completed.status_code == HTTPStatus.CREATED, completed.text
    document = completed.json()
    assert document["document_id"] == view["document_id"]
    assert document["source_kind"] == "upload"
    assert document["status"] == "active"
    assert document["current_version"] == 1
    versions = api.client.get(
        f"{base()}/knowledge-documents/{document['document_id']}/versions", headers=api_headers()
    )
    version = versions.json()["versions"][0]
    assert version["content_digest"] == _digest(content)
    assert version["byte_size"] == len(content)
    assert version["mime_type"] == "text/markdown"
    assert "object_key" not in versions.text
    download = api.client.get(
        f"{base()}/knowledge-documents/{document['document_id']}/versions/1:download",
        headers=api_headers(),
    )
    assert download.status_code == HTTPStatus.OK
    assert download.content == content
    assert download.headers["content-type"].startswith("text/markdown")


def test_completed_session_cannot_be_completed_twice(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    content = b"only once"
    view = _create_session(api.client, kb["kb_id"], UploadSpec(content)).json()
    assert _put(view["upload"]["url"], content, "text/plain").status_code == HTTPStatus.OK
    assert _complete(api.client, view["upload_session_id"]).status_code == HTTPStatus.CREATED
    replay = _complete(api.client, view["upload_session_id"])
    assert replay.status_code == HTTPStatus.CREATED
    fresh_key = _complete(api.client, view["upload_session_id"], key="complete-2")
    expect_problem(fresh_key, HTTPStatus.CONFLICT, "upload_session_not_open")


@pytest.mark.parametrize("mismatch", ["size", "digest", "mime"])
def test_completion_rejects_mismatching_objects(api: ApiHarness, mismatch: str) -> None:
    kb = create_kb(api.client).json()
    content = b"declared body"
    spec = UploadSpec(content, byte_size=len(content) + 1 if mismatch == "size" else None)
    view = _create_session(api.client, kb["kb_id"], spec).json()
    uploaded = b"other body!!" if mismatch == "digest" else content
    mime = "text/html" if mismatch == "mime" else "text/plain"
    assert _put(view["upload"]["url"], uploaded, mime).status_code == HTTPStatus.OK
    rejected = _complete(api.client, view["upload_session_id"])
    body = expect_problem(rejected, HTTPStatus.UNPROCESSABLE_ENTITY, "upload_mismatch")
    details = body.get("extensions", {}).get("com.omniagent.ars/knowledge", {})
    assert mismatch in str(details) or mismatch in body["detail"]


def test_expired_or_foreign_session_cannot_be_completed(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    content = b"expiring"
    view = _create_session(api.client, kb["kb_id"], UploadSpec(content)).json()
    assert _put(view["upload"]["url"], content, "text/plain").status_code == HTTPStatus.OK
    foreign = _complete(api.client, view["upload_session_id"], caller=Caller(caller_id=CALLER_B))
    expect_problem(foreign, HTTPStatus.NOT_FOUND, "upload_session_not_found")
    api.clock.advance(SESSION_LIFETIME + timedelta(seconds=1))
    expired = _complete(api.client, view["upload_session_id"])
    expect_problem(expired, HTTPStatus.CONFLICT, "upload_session_not_open")


def test_object_key_and_non_text_mime_are_rejected(api: ApiHarness) -> None:
    kb = create_kb(api.client).json()
    smuggled = _create_session(
        api.client,
        kb["kb_id"],
        UploadSpec(b"x", extra={"object_key": "knowledge/tenant/caller/kb/doc/ver/abc"}),
        caller=Caller(key="upload-key"),
    )
    assert smuggled.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert "object_key" in smuggled.text
    pdf = _create_session(
        api.client,
        kb["kb_id"],
        UploadSpec(b"%PDF", "application/pdf"),
        caller=Caller(key="upload-pdf"),
    )
    expect_problem(pdf, HTTPStatus.UNPROCESSABLE_ENTITY, "capability_unsupported")
    too_large = _create_session(
        api.client,
        kb["kb_id"],
        UploadSpec(b"x", byte_size=MAX_UPLOAD_BYTES + 1),
        caller=Caller(key="upload-big"),
    )
    expect_problem(too_large, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "upload_too_large")
