"""worker 驱动：经真实服务层手动执行任务，并读取数据库事实供断言。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any
from uuid import UUID

from knowledge.text.api_steps import (
    Caller,
    DocumentSpec,
    accepted_task,
    create_text_document,
    ingest,
    read_task,
)
from knowledge.text.harness import ApiHarness
from knowledge.text.seeds import delete_chunks_from_ordinal
from knowledge.text.support import CALLER_A, query_rows, query_scalar

from ars.domains.knowledge.domain.tasks import KnowledgeTask

INGEST_STAGES = ("parse", "chunk", "index", "publish")
FULL_BASIS_POINTS = 10000
STAGE_WEIGHT = 2500


async def run_worker(
    harness: ApiHarness, task_id: UUID | str, *, owner: str
) -> KnowledgeTask | None:
    return await harness.services.worker.run_once(CALLER_A, UUID(str(task_id)), owner=owner)


async def create_document(
    harness: ApiHarness, kb_id: str, spec: DocumentSpec, *, key: str
) -> dict[str, Any]:
    response = create_text_document(harness.client, kb_id, spec, Caller(key=f"doc-{key}"))
    assert response.status_code == HTTPStatus.CREATED, response.text
    return response.json()


async def ingest_and_run(
    harness: ApiHarness,
    kb_id: str,
    spec: DocumentSpec,
    *,
    owner: str = "worker-1",
    key: str = "ingest-1",
) -> dict[str, Any]:
    """创建文本文档 → 接受摄入任务 → 手动执行 worker → 返回文档与任务视图。"""

    document = await create_document(harness, kb_id, spec, key=f"doc-{key}")
    task = accepted_task(ingest(harness.client, document["document_id"], Caller(key=key)))
    result = await run_worker(harness, task["task_id"], owner=owner)
    view = read_task(harness.client, task["task_id"]).json()
    return {"document": document, "task": task, "result": result, "view": view}


async def chunk_rows(harness: ApiHarness, document_id: str) -> list[Any]:
    return await query_rows(
        harness.postgres,
        "SELECT ordinal, chunk_digest, index_revision FROM knowledge.chunks "
        "WHERE document_id = :document_id ORDER BY ordinal",
        document_id=UUID(document_id),
    )


async def remove_chunks_from(harness: ApiHarness, document_id: str, *, ordinal: int) -> int:
    """按文档定位当前版本，删除 ordinal >= N 的 chunk，模拟前一 worker 只写了前 N 个。"""

    version_id = await query_scalar(
        harness.postgres,
        "SELECT version_id FROM knowledge.document_versions WHERE document_id = :document_id",
        document_id=UUID(document_id),
    )
    return await delete_chunks_from_ordinal(
        harness.postgres, CALLER_A, UUID(str(version_id)), ordinal=ordinal
    )


def stage_status(view: dict[str, Any]) -> dict[str, str]:
    extensions = view["extensions"]["com.omniagent.ars/knowledge"]
    return {stage["name"]: stage["status"] for stage in extensions["stages"]}


def assert_succeeded(view: dict[str, Any]) -> None:
    assert view["status"] == "succeeded"
    assert stage_status(view) == dict.fromkeys(INGEST_STAGES, "succeeded")
    assert view["progress"]["percent_basis_points"] == FULL_BASIS_POINTS
    assert view["finished_at"] is not None
