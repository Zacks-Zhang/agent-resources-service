"""feature 步骤（二）：fencing、上传、ACL、tombstone、事件、能力与超时。"""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from typing import Any
from uuid import UUID

from knowledge.text.api_steps import (
    CALLER_B,
    Caller,
    DocumentSpec,
    accepted_task,
    base,
    create_text_document,
    expect_problem,
    ingest,
)
from knowledge.text.bdd_steps import (
    caller_a_owns_kb,
    client,
    kb_id,
)
from knowledge.text.support import (
    CALLER_A,
    read_events,
)
from knowledge.text.test_fencing import stale_takeover
from knowledge.text.test_upload import UploadSpec, _complete, _create_session, _put
from pytest_bdd import given, then, when

from ars.domains.knowledge.application.unit_of_work import KnowledgeUnitOfWork
from ars.domains.knowledge.domain import (
    StageName,
    StageProgress,
    StageStatus,
    StaleLease,
)
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork

PUBLISH_TRANSACTION = 4
KB_REVISION_AFTER_ONE_PUBLISH = 2
NEEDLE = "发布计划"
S3_404 = "not_found"
ROLLBACK_MARKER = "rollback-marker"
MISMATCH_KINDS = 3


@given("caller A 拥有一个知识库与一个排队中的摄入任务")
def queued_ingest_task(world: dict[str, Any]) -> None:
    caller_a_owns_kb(world)
    document = create_text_document(
        client(world),
        kb_id(world),
        DocumentSpec("fencing", "需要发布的正文"),
        Caller(key="doc-fence"),
    )
    assert document.status_code == HTTPStatus.CREATED, document.text
    world["document"] = document.json()
    world["task"] = _accepted_ingest(world, "ingest-fence")


def _accepted_ingest(world: dict[str, Any], key: str) -> dict[str, Any]:
    return accepted_task(ingest(client(world), world["document"]["document_id"], Caller(key=key)))


@when("worker 1 认领任务后租约过期，worker 2 认领并完成任务")
def stale_worker_blocked(world: dict[str, Any]) -> None:
    world["outcome"] = world["runner"].run(
        stale_takeover(
            world["harness"], UUID(str(world["task"]["task_id"])), block_at=PUBLISH_TRANSACTION
        )
    )


@then("worker 1 的进度写入、完成与发布都被拒绝为 StaleLease")
def stale_writes_rejected(world: dict[str, Any]) -> None:
    harness = world["harness"]
    task_id = UUID(str(world["outcome"]["task_id"]))

    async def rejected() -> None:
        uow: KnowledgeUnitOfWork = PostgresKnowledgeUnitOfWork(harness.postgres.app_factory)
        scope = CALLER_A
        async with uow(scope) as tx:
            current = await tx.tasks.get(scope, task_id)
            assert current is not None
            for stage in (StageName.PARSE, StageName.PUBLISH):
                progressed = current.with_stage(StageProgress(stage, StageStatus.SUCCEEDED))
                try:
                    await tx.tasks.save(scope, progressed, owner="worker-1")
                except StaleLease:
                    pass
                else:
                    raise AssertionError("stale worker save must raise StaleLease")

    world["runner"].run(rejected())


@then("published_index_revision 只反映 worker 2 的发布")
def pointer_only_from_worker_2(world: dict[str, Any]) -> None:
    kb = (
        client(world)
        .get(f"{base()}/knowledge-bases/{kb_id(world)}", headers=Caller().headers_for())
        .json()
    )
    assert kb["published_index_revision"] == 1
    assert kb["revision"] == KB_REVISION_AFTER_ONE_PUBLISH
    events = world["runner"].run(read_events(world["postgres"]))
    published = [e for e in events if e["event_type"] == "knowledge.kb.index_published"]
    assert len(published) == 1


@when("caller A 创建声明大小、digest 与 mime 的上传会话")
def create_upload_session(world: dict[str, Any]) -> None:
    world["uploaded"] = "季度发布计划".encode()
    response = _create_session(
        client(world), kb_id(world), UploadSpec(world["uploaded"]), Caller(key="upload-1")
    )
    assert response.status_code == HTTPStatus.CREATED, response.text
    world["session"] = response.json()


@then("响应包含 PUT 预签名 URL、有效期为 600 秒且不含 object_key")
def presigned_url_shape(world: dict[str, Any]) -> None:
    upload = world["session"]["upload"]
    assert upload["method"] == "PUT"
    assert "X-Amz-Expires=600" in upload["url"]
    assert "object_key" not in str(world["session"])


@when("caller A 通过预签名 URL 上传匹配的对象并完成会话")
def upload_matching_object(world: dict[str, Any]) -> None:
    view = world["session"]
    assert _put(view["upload"]["url"], world["uploaded"], "text/plain").status_code == HTTPStatus.OK
    completed = _complete(client(world), view["upload_session_id"])
    assert completed.status_code == HTTPStatus.CREATED, completed.text
    world["uploaded_document"] = completed.json()


@then("文档以 upload 来源创建且下载得到相同字节")
def uploaded_document_downloads(world: dict[str, Any]) -> None:
    document = world["uploaded_document"]
    assert document["source_kind"] == "upload"
    download = client(world).get(
        f"{base()}/knowledge-documents/{document['document_id']}/versions/1:download",
        headers=Caller().headers_for(),
    )
    assert download.status_code == HTTPStatus.OK
    assert download.content == world["uploaded"]


@then("同一会话不能再次完成")
def session_is_single_use(world: dict[str, Any]) -> None:
    again = _complete(client(world), world["session"]["upload_session_id"], key="complete-2")
    expect_problem(again, HTTPStatus.CONFLICT, "upload_session_not_open")


@when("上传对象的大小、digest 或 mime 与声明不符")
def upload_mismatching_objects(world: dict[str, Any]) -> None:
    world["mismatch"] = []
    for kind in ("size", "digest", "mime"):
        content = b"declared body"
        spec = UploadSpec(content, byte_size=len(content) + 1 if kind == "size" else None)
        session = _create_session(client(world), kb_id(world), spec, Caller(key=f"upload-{kind}"))
        assert session.status_code == HTTPStatus.CREATED, session.text
        view = session.json()
        uploaded = b"other body!!" if kind == "digest" else content
        mime = "text/html" if kind == "mime" else "text/plain"
        assert _put(view["upload"]["url"], uploaded, mime).status_code == HTTPStatus.OK
        world["mismatch"].append(
            _complete(client(world), view["upload_session_id"], key=f"complete-{kind}")
        )


@then("完成请求被拒绝为 422 upload_mismatch")
def mismatches_rejected(world: dict[str, Any]) -> None:
    assert len(world["mismatch"]) == MISMATCH_KINDS
    for response in world["mismatch"]:
        expect_problem(response, HTTPStatus.UNPROCESSABLE_ENTITY, "upload_mismatch")


@when("会话已过期，或由 caller B 完成该会话")
def expired_or_foreign_session(world: dict[str, Any]) -> None:
    content = b"expiring"
    session = _create_session(
        client(world), kb_id(world), UploadSpec(content), Caller(key="upload-exp")
    )
    view = session.json()
    assert _put(view["upload"]["url"], content, "text/plain").status_code == HTTPStatus.OK
    world["foreign"] = _complete(
        client(world), view["upload_session_id"], caller=Caller(caller_id=CALLER_B)
    )
    world["harness"].clock.advance(timedelta(minutes=16))
    world["expired"] = _complete(client(world), view["upload_session_id"], key="complete-exp")


@then("完成请求分别被拒绝为 409 upload_session_not_open 与 404 upload_session_not_found")
def expired_and_foreign_rejected(world: dict[str, Any]) -> None:
    expect_problem(world["expired"], HTTPStatus.CONFLICT, "upload_session_not_open")
    expect_problem(world["foreign"], HTTPStatus.NOT_FOUND, "upload_session_not_found")
