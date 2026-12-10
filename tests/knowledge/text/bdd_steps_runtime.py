"""feature 步骤（三）：ACL 下推、tombstone 与清理、事件同事务、能力错误与检索超时。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any

from knowledge.text.api_steps import (
    CALLER_B,
    Caller,
    DocumentSpec,
    KbSpec,
    accepted_task,
    base,
    create_kb,
    create_text_document,
    delete_document,
    expect_problem,
    hits,
    index_config,
    ingest,
    query,
    read_chunk,
    read_document,
)
from knowledge.text.bdd_steps import (
    NEEDLE,
    TEXT,
    _ingest,
    _query,
    caller_a_owns_kb,
    client,
    kb_id,
    kb_with_ingested_document,
)
from knowledge.text.harness import object_store
from knowledge.text.support import CALLER_A, payload_text, query_rows, read_events
from knowledge.text.test_retrieval import USER_A, USER_B
from knowledge.text.test_retrieval_timeout_mapping import _UnitOfWork, _wrapped_cancel
from knowledge.text.test_tombstone import (
    FailingDeleteStore,
    _cleanup_task_id,
    _document_state,
    _object_key,
)
from knowledge.text.test_upload import UploadSpec, _create_session
from knowledge.text.worker_steps import run_worker
from pytest_bdd import given, then, when

from ars.domains.knowledge.application.ingestion import KnowledgeWorker
from ars.domains.knowledge.application.retrieval import RetrievalService
from ars.domains.knowledge.application.unit_of_work import KnowledgeUnitOfWork
from ars.domains.knowledge.domain import ObjectUnavailable
from ars.domains.knowledge.domain.events import knowledge_event
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork

ROLLBACK_MARKER = "rollback-marker"
UNPUBLISHED_REVISION = 2
FOREIGN_CODES = ["knowledge_base_not_found", "document_not_found", "chunk_not_found"]


@given("caller A 的 actor 创建了带 actor 维度的文档，caller B 拥有相同 user id 的同名知识库")
def actor_document_and_other_caller_kb(world: dict[str, Any]) -> None:
    caller_a_owns_kb(world)
    actor = Caller(assertion=world["harness"].identity.assertion)
    world["actor"] = actor
    document = create_text_document(
        client(world), kb_id(world), DocumentSpec("actor 文档", TEXT), actor
    )
    assert document.status_code == HTTPStatus.CREATED, document.text
    world["document"] = document.json()
    task = accepted_task(ingest(client(world), world["document"]["document_id"], actor))
    world["runner"].run(run_worker(world["harness"], task["task_id"], owner="bdd-actor"))
    foreign = create_kb(
        client(world), KbSpec(name="知识库"), Caller(caller_id=CALLER_B, key="kb-b")
    )
    assert foreign.status_code == HTTPStatus.CREATED, foreign.text


@when("CALLER_ONLY 主体检索 caller A 的知识库")
def caller_only_queries(world: dict[str, Any]) -> None:
    _query(world, NEEDLE)


@then("结果为空")
def no_hits(world: dict[str, Any]) -> None:
    assert hits(world["retrieval"]) == []


@when("caller A 的 actor 附带与自身一致的过滤检索")
def actor_queries_with_own_filter(world: dict[str, Any]) -> None:
    response = query(
        client(world),
        [kb_id(world)],
        NEEDLE,
        world["actor"],
        filter={"user": USER_A, "agent": None, "session": None},
    )
    assert response.status_code == HTTPStatus.OK, response.text
    world["retrieval"] = response.json()


@then("命中该文档")
def document_hit(world: dict[str, Any]) -> None:
    found = hits(world["retrieval"])
    assert [hit["document_id"] for hit in found] == [world["document"]["document_id"]]


@when("caller A 的 actor 附带其他 user 的过滤检索")
def actor_queries_with_other_filter(world: dict[str, Any]) -> None:
    world["violation"] = query(
        client(world),
        [kb_id(world)],
        NEEDLE,
        world["actor"],
        filter={"user": USER_B, "agent": None, "session": None},
    )


@then("请求被拒绝为 403 scope_violation")
def scope_violation(world: dict[str, Any]) -> None:
    expect_problem(world["violation"], HTTPStatus.FORBIDDEN, "scope_violation")


@when("caller B 读取 caller A 的知识库、文档或 chunk")
def caller_b_reads_caller_a(world: dict[str, Any]) -> None:
    chunk_id = (
        client(world)
        .get(
            f"{base()}/knowledge-documents/{world['document']['document_id']}/chunks",
            headers=world["actor"].headers_for(),
        )
        .json()["chunks"][0]["chunk_id"]
    )
    foreign = Caller(caller_id=CALLER_B)
    world["foreign_reads"] = [
        client(world).get(
            f"{base(CALLER_B)}/knowledge-bases/{kb_id(world)}", headers=foreign.headers_for()
        ),
        read_document(client(world), world["document"]["document_id"], foreign),
        read_chunk(client(world), chunk_id, foreign),
    ]


@then("响应与资源不存在不可区分")
def indistinguishable_from_absent(world: dict[str, Any]) -> None:
    codes = [
        expect_problem(r, HTTPStatus.NOT_FOUND, r.json()["code"])["code"]
        for r in world["foreign_reads"]
    ]
    assert codes == ["knowledge_base_not_found", "document_not_found", "chunk_not_found"]


@when("caller A 以尚未发布的 index_revision 检索")
def query_unpublished_revision(world: dict[str, Any]) -> None:
    building = client(world).post(
        f"{base()}/knowledge-bases/{kb_id(world)}/index-revisions",
        headers=Caller(key="ir-2").headers_for(),
        json={"index_config": index_config(chunking={"max_chars": 256, "overlap_chars": 16})},
    )
    assert building.status_code == HTTPStatus.CREATED, building.text
    world["not_ready"] = query(client(world), [kb_id(world)], NEEDLE, index_revision=2)


@then("请求被拒绝为 409 index_not_ready")
def index_not_ready(world: dict[str, Any]) -> None:
    expect_problem(world["not_ready"], HTTPStatus.CONFLICT, "index_not_ready")


@given("caller A 拥有一个已摄入并可检索的文档")
def ingested_and_retrievable(world: dict[str, Any]) -> None:
    kb_with_ingested_document(world)
    _query(world, NEEDLE)
    assert hits(world["retrieval"])


@when("caller A 删除该文档")
def delete_the_document(world: dict[str, Any]) -> None:
    response = delete_document(client(world), world["document"]["document_id"])
    assert response.status_code == HTTPStatus.OK, response.text
    world["deleted"] = response.json()


@then("文档立即变为 deleted 且 cleanup_status 为 pending")
def document_tombstoned(world: dict[str, Any]) -> None:
    assert world["deleted"]["status"] == "deleted"
    assert world["deleted"]["cleanup_status"] == "pending"


@then("新的检索立即不再命中该文档")
def new_query_excludes(world: dict[str, Any]) -> None:
    _query(world, NEEDLE)
    assert hits(world["retrieval"]) == []


@when("后台清理删除对象存储内容时遇到 404")
def cleanup_meets_404(world: dict[str, Any]) -> None:
    harness = world["harness"]
    key = world["runner"].run(_object_key(harness, world["document"]["document_id"]))
    store = object_store(harness.postgres)
    assert world["runner"].run(store.delete(key=key)) == "deleted"
    task_id = world["runner"].run(_cleanup_task_id(harness, world["document"]["document_id"]))
    world["cleanup"] = world["runner"].run(run_worker(harness, task_id, owner="cleanup-404"))

    async def absent() -> bool:
        try:
            await store.get(key=key, max_bytes=16)
        except ObjectUnavailable:
            return True
        return False

    assert world["runner"].run(absent())


@then("清理任务成功且文档 cleanup_status 变为 confirmed")
def cleanup_confirmed(world: dict[str, Any]) -> None:
    assert world["cleanup"] is not None and world["cleanup"].status.value == "succeeded"
    state = world["runner"].run(_document_state(world["harness"], world["document"]["document_id"]))
    assert state[:2] == ("deleted", "confirmed")


@then("文档仍然不可检索")
def still_invisible(world: dict[str, Any]) -> None:
    _query(world, NEEDLE)
    assert hits(world["retrieval"]) == []


@when("对象存储清理抛出异常")
def cleanup_store_fails(world: dict[str, Any]) -> None:
    harness = world["harness"]
    second = create_text_document(
        client(world), kb_id(world), DocumentSpec("第二份", TEXT), Caller(key="doc-2")
    )
    assert second.status_code == HTTPStatus.CREATED, second.text
    task = accepted_task(
        ingest(client(world), second.json()["document_id"], Caller(key="ingest-2"))
    )
    world["runner"].run(run_worker(harness, task["task_id"], owner="bdd-worker-2"))
    assert (
        delete_document(
            client(world), second.json()["document_id"], Caller(key="delete-2")
        ).status_code
        == HTTPStatus.OK
    )
    world["document"] = second.json()
    task_id = world["runner"].run(_cleanup_task_id(harness, second.json()["document_id"]))
    failing = KnowledgeWorker(
        uow=PostgresKnowledgeUnitOfWork(harness.postgres.app_factory),
        clock=harness.clock,
        objects=FailingDeleteStore(object_store(harness.postgres)),
    )
    world["failed_cleanup"] = world["runner"].run(
        failing.run_once(CALLER_A, task_id, owner="cleanup-failing")
    )


@then("任务失败为 object_cleanup_failed 且文档 cleanup_status 为 reconcile_required")
def cleanup_reconcile_required(world: dict[str, Any]) -> None:
    assert world["failed_cleanup"].status.value == "failed"
    assert world["failed_cleanup"].error_code == "object_cleanup_failed"
    state = world["runner"].run(_document_state(world["harness"], world["document"]["document_id"]))
    assert state[:2] == ("deleted", "reconcile_required")


@when("caller A 创建文档、摄入任务状态变化并删除文档")
def lifecycle_changes(world: dict[str, Any]) -> None:
    caller_a_owns_kb(world)
    _ingest(world, DocumentSpec("生命周期", TEXT), key="ingest-lifecycle")
    assert (
        delete_document(client(world), world["document"]["document_id"]).status_code
        == HTTPStatus.OK
    )


@then("每个 aggregate 的事件序号从 1 开始连续递增")
def events_are_continuous(world: dict[str, Any]) -> None:
    events = world["runner"].run(read_events(world["postgres"]))
    by_aggregate: dict[str, list[int]] = {}
    for event in events:
        by_aggregate.setdefault(str(event["aggregate_id"]), []).append(int(event["aggregate_seq"]))
    assert by_aggregate
    for sequences in by_aggregate.values():
        assert sequences == list(range(1, len(sequences) + 1))


@then("事件 payload 不含正文、标题、查询或 object_key")
def payloads_are_redacted(world: dict[str, Any]) -> None:
    dumped = world["runner"].run(payload_text(world["postgres"]))
    for forbidden in (TEXT, "生命周期", NEEDLE, "knowledge/"):
        assert forbidden not in dumped


@when("业务事务回滚")
def business_transaction_rolls_back(world: dict[str, Any]) -> None:
    harness = world["harness"]

    async def rollback() -> None:
        uow: KnowledgeUnitOfWork = PostgresKnowledgeUnitOfWork(harness.postgres.app_factory)

        async with uow(CALLER_A) as tx:
            await tx.events.append(
                knowledge_event(
                    CALLER_A,
                    "kb:rollback",
                    "knowledge.kb.updated",
                    {"revision": 1},
                    occurred_at=harness.clock.now(),
                )
            )
            raise RuntimeError(ROLLBACK_MARKER)

    before = world["runner"].run(read_events(world["postgres"]))
    try:
        world["runner"].run(rollback())
    except RuntimeError as error:
        assert str(error) == ROLLBACK_MARKER
    else:
        raise AssertionError("rollback must propagate")
    world["events_before_rollback"] = before


@then("不残留事件或业务行")
def nothing_persists(world: dict[str, Any]) -> None:
    after = world["runner"].run(read_events(world["postgres"]))
    assert len(after) == len(world["events_before_rollback"])
    rows = world["runner"].run(
        query_rows(
            world["postgres"],
            "SELECT count(*) FROM knowledge.knowledge_events WHERE aggregate_id = 'kb:rollback'",
        )
    )
    assert rows == [(0,)]


@when("caller A 请求 rerank、手工修改 chunk 或上传非文本 mime")
def unsupported_capabilities(world: dict[str, Any]) -> None:
    caller_a_owns_kb(world)
    _ingest(world, DocumentSpec("能力", TEXT), key="ingest-cap")
    chunk_id = (
        client(world)
        .get(
            f"{base()}/knowledge-documents/{world['document']['document_id']}/chunks",
            headers=Caller().headers_for(),
        )
        .json()["chunks"][0]["chunk_id"]
    )
    world["unsupported"] = [
        query(client(world), [kb_id(world)], NEEDLE, rerank=True),
        client(world).patch(
            f"{base()}/knowledge-chunks/{chunk_id}",
            headers=Caller(key="patch-chunk").headers_for(),
            json={"content": "x"},
        ),
        _create_session(
            client(world),
            kb_id(world),
            UploadSpec(b"%PDF", "application/pdf"),
            Caller(key="upload-pdf"),
        ),
    ]


@then("响应为 422 capability_unsupported")
def capability_unsupported(world: dict[str, Any]) -> None:
    for response in world["unsupported"]:
        expect_problem(response, HTTPStatus.UNPROCESSABLE_ENTITY, "capability_unsupported")


@given("caller A 拥有一个已发布的知识库")
def published_kb(world: dict[str, Any]) -> None:
    caller_a_owns_kb(world)
    _ingest(world, DocumentSpec("已发布", TEXT), key="ingest-pub")


@when("PostgreSQL 语句超过 statement_timeout 被取消")
def statement_is_cancelled(world: dict[str, Any]) -> None:
    harness = world["harness"]
    harness.services.retrieval = RetrievalService(
        uow=_UnitOfWork(_wrapped_cancel()), clock=harness.clock, timeout_ms=5
    )
    world["timeout"] = query(client(world), [kb_id(world)], NEEDLE)


@then("查询被映射为 504 retrieval_timeout")
def retrieval_timeout(world: dict[str, Any]) -> None:
    expect_problem(world["timeout"], HTTPStatus.GATEWAY_TIMEOUT, "retrieval_timeout")
