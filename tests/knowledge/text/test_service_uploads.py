"""服务层直调（主线程）：上传会话创建/完成的幂等、能力、大小/digest/mime 校验、过期与失效分支。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import timedelta
from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from knowledge.text.fakes import FailingStore
from knowledge.text.harness import KnowledgeStack
from knowledge.text.principals import caller_only_principal
from knowledge.text.support import NOW
from knowledge.text.test_upload import _put
from sqlalchemy import text

from ars.domains.knowledge.application import uploads as upload_module
from ars.domains.knowledge.application.kb_commands import KnowledgeBaseCreate, RetrievalSettings
from ars.domains.knowledge.application.uploads import UploadSessionCreate
from ars.domains.knowledge.domain import IndexConfig, RetrievalMode
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    IdempotencyConflict,
    KnowledgeBaseNotActive,
    ObjectTooLarge,
    ObjectUnavailable,
    UploadMismatch,
    UploadSessionNotFound,
    UploadSessionNotOpen,
    UploadTooLarge,
)
from ars.domains.knowledge.providers.capabilities import MAX_UPLOAD_BYTES

pytestmark = pytest.mark.asyncio

DECLARED = "上传 正文".encode()
OVER_LIMIT = MAX_UPLOAD_BYTES + 1
EXPIRED = timedelta(minutes=16)
EXPIRES_IN = 600


@dataclass(frozen=True)
class SessionSpec:
    title: str = "上传文档"
    mime_type: str = "text/plain"
    byte_size: int | None = None


def _digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


async def _kb(stack: KnowledgeStack, principal: Any) -> UUID:
    created = await stack.services.bases.create(
        principal,
        KnowledgeBaseCreate(
            "上传知识库", RetrievalSettings(RetrievalMode.FULLTEXT, 10), IndexConfig()
        ),
        idempotency_key="kb-1",
    )
    return UUID(str(created.body["kb_id"]))


async def _session(
    stack: KnowledgeStack,
    principal: Any,
    kb_id: UUID,
    spec: SessionSpec = SessionSpec(),
    *,
    key: str = "upload-1",
) -> Any:
    command = UploadSessionCreate(
        title=spec.title,
        mime_type=spec.mime_type,
        byte_size=len(DECLARED) if spec.byte_size is None else spec.byte_size,
        digest=_digest(DECLARED),
    )
    return await stack.services.uploads.create_session(
        principal, kb_id, command, idempotency_key=key
    )


async def _complete(stack: KnowledgeStack, principal: Any, session_id: UUID, *, key: str) -> Any:
    return await stack.services.uploads.complete(principal, session_id, idempotency_key=key)


async def test_create_upload_session_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    created = await _session(stack, principal, kb_id)
    assert created.status_code == HTTPStatus.CREATED and created.replayed is False
    body = created.body
    assert body["upload"]["method"] == "PUT"
    assert f"X-Amz-Expires={EXPIRES_IN}" in body["upload"]["url"]
    replay = await _session(stack, principal, kb_id)
    assert replay.replayed is True and replay.body == body
    with pytest.raises(IdempotencyConflict):
        await _session(stack, principal, kb_id, SessionSpec(title="另一个标题"))
    with pytest.raises(UploadTooLarge):
        await _session(stack, principal, kb_id, SessionSpec(byte_size=OVER_LIMIT), key="upload-big")
    with pytest.raises(CapabilityUnsupported):
        await _session(
            stack, principal, kb_id, SessionSpec(mime_type="application/pdf"), key="upload-pdf"
        )
    with pytest.raises(CapabilityUnsupported):
        await _session(
            stack, principal, kb_id, SessionSpec(mime_type="text/x-custom"), key="upload-weird"
        )


async def test_complete_upload_paths(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    with pytest.raises(UploadSessionNotFound):
        await _complete(stack, principal, UUID(int=901), key="complete-missing")
    view = (await _session(stack, principal, kb_id)).body
    session_id = UUID(str(view["upload_session_id"]))
    assert _put(view["upload"]["url"], DECLARED, "text/plain").status_code == HTTPStatus.OK
    oversized = type(stack.services.uploads)(
        uow=stack.services.uploads._uow,
        clock=stack.clock,
        objects=FailingStore(get_error=ObjectTooLarge("too big")),
        url_ttl_seconds=EXPIRES_IN,
    )
    with pytest.raises(UploadMismatch) as too_big:
        await oversized.complete(principal, session_id, idempotency_key="complete-size")
    assert too_big.value.details == {"fields": ["size"]}
    completed = await _complete(stack, principal, session_id, key="complete-1")
    assert completed.status_code == HTTPStatus.CREATED
    assert completed.body["source_kind"] == "upload"
    replay = await _complete(stack, principal, session_id, key="complete-1")
    assert replay.replayed is True and replay.body == completed.body
    # 已成功的完成请求重放不得依赖对象存储：即使存储不可达也必须返回原 201，而不是 503。
    unreachable = type(stack.services.uploads)(
        uow=stack.services.uploads._uow,
        clock=stack.clock,
        objects=FailingStore(get_error=ObjectUnavailable("down")),
        url_ttl_seconds=EXPIRES_IN,
    )
    replay_offline = await unreachable.complete(principal, session_id, idempotency_key="complete-1")
    assert replay_offline.replayed is True and replay_offline.body == completed.body
    stack.clock.advance(EXPIRED)
    with pytest.raises(UploadSessionNotOpen):
        await _complete(stack, principal, session_id, key="complete-2")


async def test_complete_upload_rejects_mismatched_objects(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    digest_view = (await _session(stack, principal, kb_id)).body
    assert (
        _put(digest_view["upload"]["url"], b"x" * len(DECLARED), "text/plain").status_code
        == HTTPStatus.OK
    )
    with pytest.raises(UploadMismatch) as digest:
        await _complete(
            stack, principal, UUID(str(digest_view["upload_session_id"])), key="complete-digest"
        )
    assert digest.value.details == {"fields": ["digest"]}
    mime_view = (await _session(stack, principal, kb_id, key="upload-mime")).body
    assert _put(mime_view["upload"]["url"], DECLARED, "text/html").status_code == HTTPStatus.OK
    with pytest.raises(UploadMismatch) as mime:
        await _complete(
            stack, principal, UUID(str(mime_view["upload_session_id"])), key="complete-mime"
        )
    assert mime.value.details == {"fields": ["mime"]}


async def test_complete_upload_requires_an_active_knowledge_base(stack: KnowledgeStack) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    view = (await _session(stack, principal, kb_id)).body
    session_id = UUID(str(view["upload_session_id"]))
    assert _put(view["upload"]["url"], DECLARED, "text/plain").status_code == HTTPStatus.OK
    async with stack.postgres.admin_engine.begin() as connection:
        await connection.execute(
            text(
                "UPDATE knowledge.knowledge_bases SET status = 'deleted', "
                "cleanup_status = 'pending', tombstoned_at = :now WHERE kb_id = :kb_id"
            ),
            {"now": NOW, "kb_id": kb_id},
        )
    with pytest.raises(KnowledgeBaseNotActive):
        await _complete(stack, principal, session_id, key="complete-inactive")


async def test_complete_upload_idempotency_edge_paths(
    stack: KnowledgeStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    principal = await caller_only_principal()
    kb_id = await _kb(stack, principal)
    first = (await _session(stack, principal, kb_id, key="upload-race-1")).body
    second = (await _session(stack, principal, kb_id, key="upload-race-2")).body
    first_id, second_id = (
        UUID(str(first["upload_session_id"])),
        UUID(str(second["upload_session_id"])),
    )
    for view in (first, second):
        assert _put(view["upload"]["url"], DECLARED, "text/plain").status_code == HTTPStatus.OK
    completed = await _complete(stack, principal, first_id, key="complete-race")
    assert completed.status_code == HTTPStatus.CREATED
    # 同键不同请求（另一个会话）在无锁预检阶段即冲突，不会读取对象存储。
    with pytest.raises(IdempotencyConflict):
        await _complete(stack, principal, second_id, key="complete-race")
    # 预检之后、加锁之前被并发提交：加锁复核必须重放原响应，而不是再次执行命令。
    monkeypatch.setattr(upload_module, "peek_idempotency", _no_peek)
    late = await _complete(stack, principal, first_id, key="complete-race")
    assert late.replayed is True and late.body == completed.body


async def _no_peek(tx: Any, scope: Any, command: Any) -> None:
    del tx, scope, command
