"""features/knowledge/knowledge_text.feature 的步骤（一）：摄入、检索引用、幂等与中断恢复。"""

from __future__ import annotations

from collections.abc import Iterator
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
    hits,
    ingest,
    list_chunks,
    query,
    read_chunk,
    read_task,
)
from knowledge.text.harness import LoopRunner, build_api_harness
from knowledge.text.runtime import KnowledgePostgres
from knowledge.text.worker_steps import (
    INGEST_STAGES,
    assert_succeeded,
    chunk_rows,
    remove_chunks_from,
    run_worker,
)
from pytest_bdd import given, then, when

from ars.domains.knowledge.application.ingestion import chunk_digest
from ars.domains.knowledge.domain import IndexConfig, MimeKind
from ars.domains.knowledge.providers.parsing import parse_and_chunk

TEXT = "季度 发布计划 的第一段。\n\n第二段正文。"
NEEDLE = "发布计划"
LONG_TEXT = f"知识 片段 {NEEDLE} 正文。\n\n" * 400
MARKDOWN = "# 发布计划\n\n第一段正文。\n\n## 风险\n\n风险正文。\n\n### 缓解措施\n\n缓解措施正文。"
RISK_NEEDLE = "风险正文"
H1_PATH = "H1:发布计划"
RISK_PATH = "H1:发布计划/H2:风险"
KEPT_CHUNKS = 2


@pytest.fixture
def world(clean_knowledge: None, knowledge_postgres: KnowledgePostgres) -> Iterator[dict[str, Any]]:
    runner = LoopRunner()
    harness = build_api_harness(knowledge_postgres)
    world: dict[str, Any] = {"runner": runner, "harness": harness, "postgres": knowledge_postgres}
    with harness.client:
        yield world
    runner.close()


def client(world: dict[str, Any]) -> Any:
    return world["harness"].client


def kb_id(world: dict[str, Any]) -> str:
    return str(world["kb"]["kb_id"])


def _ingest(world: dict[str, Any], spec: DocumentSpec, *, key: str) -> None:
    document = create_text_document(client(world), kb_id(world), spec, Caller(key=f"doc-{key}"))
    assert document.status_code == HTTPStatus.CREATED, document.text
    world["document"] = document.json()
    world["task"] = accepted_task(
        ingest(client(world), world["document"]["document_id"], Caller(key=key))
    )
    world["runner"].run(run_worker(world["harness"], world["task"]["task_id"], owner="bdd-worker"))
    world["view"] = read_task(client(world), world["task"]["task_id"]).json()


def _query(world: dict[str, Any], needle: str) -> None:
    response = query(client(world), [kb_id(world)], needle)
    assert response.status_code == HTTPStatus.OK, response.text
    world["retrieval"] = response.json()


@given("caller A 拥有一个知识库")
def caller_a_owns_kb(world: dict[str, Any]) -> None:
    response = create_kb(client(world), KbSpec())
    assert response.status_code == HTTPStatus.CREATED, response.text
    world["kb"] = response.json()


@given("caller A 拥有一个知识库并已摄入一个文档")
def kb_with_ingested_document(world: dict[str, Any]) -> None:
    caller_a_owns_kb(world)
    _ingest(world, DocumentSpec("长文档", LONG_TEXT), key="ingest-1")


@when("caller A 按文本创建文档并完成摄入任务")
def create_text_document_and_ingest(world: dict[str, Any]) -> None:
    _ingest(world, DocumentSpec("季度发布计划", TEXT), key="ingest-1")


@then("摄入任务成功且 parse、chunk、index、publish 四个阶段全部完成")
def task_succeeded_all_stages(world: dict[str, Any]) -> None:
    assert_succeeded(world["view"])
    stages = world["view"]["extensions"]["com.omniagent.ars/knowledge"]["stages"]
    assert [stage["name"] for stage in stages] == list(INGEST_STAGES)


@then("检索命中该文档并返回 ts_rank_cd 分数")
def retrieval_hits_with_score(world: dict[str, Any]) -> None:
    _query(world, NEEDLE)
    found = hits(world["retrieval"])
    assert world["retrieval"]["score_kind"] == "ts_rank_cd"
    assert found and all(0 < hit["score"] <= 1 for hit in found)


@then("响应中的 index_revision 与知识库的 published_index_revision 一致")
def revision_matches_published(world: dict[str, Any]) -> None:
    published = (
        client(world)
        .get(f"{base()}/knowledge-bases/{kb_id(world)}", headers=Caller().headers_for())
        .json()
    )
    revisions = {group["index_revision"] for group in world["retrieval"]["groups"]}
    assert revisions == {published["published_index_revision"]}


@then("命中携带文档版本、chunk 定位信息与引用 URI")
def hit_carries_version_locator_and_citation(world: dict[str, Any]) -> None:
    hit = hits(world["retrieval"])[0]
    group = world["retrieval"]["groups"][0]
    assert hit["document_id"] == world["document"]["document_id"]
    assert hit["version"] == 1
    assert UUID(hit["version_id"]) and UUID(hit["chunk_id"])
    assert 0 <= hit["start_offset"] < hit["end_offset"]
    assert hit["citation_uri"] == (
        f"urn:ars:knowledge:chunk:{kb_id(world)}:{hit['document_id']}:{hit['version']}:"
        f"{hit['chunk_id']}:{group['index_revision']}"
    )
    world["hit"] = hit


@then("通过引用 URI 中的 chunk_id 读取到同一文本片段")
def chunk_by_citation_matches(world: dict[str, Any]) -> None:
    chunk = read_chunk(client(world), world["hit"]["chunk_id"])
    assert chunk.status_code == HTTPStatus.OK
    assert chunk.json()["content"] == world["hit"]["text"]


@when('caller A 创建包含一级标题 "发布计划" 与其下小节 "风险" 的 Markdown 文档并摄入')
def create_markdown_and_ingest(world: dict[str, Any]) -> None:
    _ingest(world, DocumentSpec("Markdown 发布计划", MARKDOWN, "text/markdown"), key="ingest-md")
    _query(world, RISK_NEEDLE)


@then('每个命中的 structure_path 以 "H1:发布计划" 开头')
def structure_paths_start_with_h1(world: dict[str, Any]) -> None:
    found = hits(world["retrieval"])
    assert found
    assert all(hit["structure_path"].startswith(H1_PATH) for hit in found)


@then('"风险" 小节下的文本所在 chunk 的 structure_path 为 "H1:发布计划/H2:风险"')
def risk_section_path(world: dict[str, Any]) -> None:
    risk = [hit for hit in hits(world["retrieval"]) if RISK_NEEDLE in hit["text"]]
    assert risk and all(hit["structure_path"] == RISK_PATH for hit in risk)


@then("使用同一 IndexRevision 配置重新切分得到相同的 chunk_digest 序列")
def chunking_is_reproducible(world: dict[str, Any]) -> None:
    listing = list_chunks(client(world), world["document"]["document_id"]).json()
    config = IndexConfig()
    drafts = parse_and_chunk(MARKDOWN, MimeKind.TEXT_MARKDOWN, config)
    version_id = UUID(listing["chunks"][0]["version_id"])
    expected = [chunk_digest(config.config_digest, version_id, draft) for draft in drafts]
    assert [chunk["chunk_digest"] for chunk in listing["chunks"]] == expected


@when("相同的 document_version 与 index_revision 再次摄入")
def ingest_again(world: dict[str, Any]) -> None:
    world["before"] = world["runner"].run(
        chunk_rows(world["harness"], world["document"]["document_id"])
    )
    world["second"] = accepted_task(
        ingest(client(world), world["document"]["document_id"], Caller(key="ingest-again"))
    )
    world["runner"].run(
        run_worker(world["harness"], world["second"]["task_id"], owner="bdd-worker-2")
    )


@then("chunk 数量不变且 chunk_digest 集合相同")
def chunks_unchanged(world: dict[str, Any]) -> None:
    after = world["runner"].run(chunk_rows(world["harness"], world["document"]["document_id"]))
    assert [tuple(row) for row in after] == [tuple(row) for row in world["before"]]


@when("另一个任务只写入了部分 chunk 后 worker 中断，新 worker 重新执行该任务")
def partial_chunks_then_resume(world: dict[str, Any]) -> None:
    complete = world["runner"].run(chunk_rows(world["harness"], world["document"]["document_id"]))
    world["complete"] = len(complete)
    assert world["complete"] > KEPT_CHUNKS
    world["removed"] = world["runner"].run(
        remove_chunks_from(world["harness"], world["document"]["document_id"], ordinal=KEPT_CHUNKS)
    )
    world["resumed"] = accepted_task(
        ingest(
            client(world),
            world["document"]["document_id"],
            Caller(key="reindex-resume"),
            reindex=True,
        )
    )
    world["runner"].run(
        run_worker(world["harness"], world["resumed"]["task_id"], owner="bdd-worker-3")
    )


@then("新 worker 只插入尚未完成的 chunk")
def only_missing_chunks_inserted(world: dict[str, Any]) -> None:
    after = world["runner"].run(chunk_rows(world["harness"], world["document"]["document_id"]))
    assert len(after) - KEPT_CHUNKS == world["complete"] - KEPT_CHUNKS
    assert world["removed"] == world["complete"] - KEPT_CHUNKS


@then("最终 chunk 完整且任务成功")
def final_chunks_complete(world: dict[str, Any]) -> None:
    after = world["runner"].run(chunk_rows(world["harness"], world["document"]["document_id"]))
    assert len(after) == world["complete"]
    assert_succeeded(read_task(client(world), world["resumed"]["task_id"]).json())
