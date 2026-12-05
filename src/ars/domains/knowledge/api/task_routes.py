"""摄入/重新索引、chunk、任务与检索端点（/api/v1，tags=knowledge）。"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import Response

from ars.domains.knowledge.api.dependencies import (
    ChunkParam,
    DocumentParam,
    IdempotencyKey,
    Principal,
    Services,
    TaskParam,
)
from ars.domains.knowledge.api.http import (
    IndexRevisionQuery,
    accepted_response,
    retrieval_request,
    view_response,
)
from ars.domains.knowledge.api.responses import (
    ChunkListOut,
    ChunkOut,
    RetrievalResponseOut,
    TaskOut,
)
from ars.domains.knowledge.api.schemas import RetrievalQueryIn

_DOCUMENTS = "/callers/{caller_id}/knowledge-documents"


async def ingest_document(
    document_id: DocumentParam,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    accepted = await services.documents.ingest(
        principal, document_id, idempotency_key=idempotency_key
    )
    return accepted_response(accepted, principal.caller)


async def reindex_document(
    document_id: DocumentParam,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    accepted = await services.documents.reindex(
        principal, document_id, idempotency_key=idempotency_key
    )
    return accepted_response(accepted, principal.caller)


async def list_chunks(
    document_id: DocumentParam,
    principal: Principal,
    services: Services,
    index_revision: IndexRevisionQuery = None,
) -> Response:
    return view_response(
        await services.queries.list_chunks(principal, document_id, index_revision=index_revision)
    )


async def read_chunk(chunk_id: ChunkParam, principal: Principal, services: Services) -> Response:
    return view_response(await services.queries.get_chunk(principal, chunk_id))


async def update_chunk(
    chunk_id: ChunkParam,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    await services.queries.update_chunk(principal, chunk_id, idempotency_key=idempotency_key)


async def read_task(task_id: TaskParam, principal: Principal, services: Services) -> Response:
    return view_response(await services.tasks.get(principal, task_id))


async def retry_task(
    task_id: TaskParam,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    accepted = await services.tasks.retry(principal, task_id, idempotency_key=idempotency_key)
    return accepted_response(accepted, principal.caller)


async def query_knowledge(
    body: RetrievalQueryIn, principal: Principal, services: Services
) -> Response:
    return view_response(await services.retrieval.query(principal, retrieval_request(body)))


def register(router: APIRouter) -> None:
    """把本模块的端点显式注册到共享路由对象（避免多层 include 路由）。"""

    router.add_api_route(
        _DOCUMENTS + "/{document_id}:ingest",
        ingest_document,
        methods=["POST"],
        status_code=202,
        response_model=TaskOut,
        operation_id="ingest_document",
    )
    router.add_api_route(
        _DOCUMENTS + "/{document_id}:reindex",
        reindex_document,
        methods=["POST"],
        status_code=202,
        response_model=TaskOut,
        operation_id="reindex_document",
    )
    router.add_api_route(
        _DOCUMENTS + "/{document_id}/chunks",
        list_chunks,
        methods=["GET"],
        response_model=ChunkListOut,
        operation_id="list_chunks",
    )
    router.add_api_route(
        "/callers/{caller_id}/knowledge-chunks/{chunk_id}",
        read_chunk,
        methods=["GET"],
        response_model=ChunkOut,
        operation_id="read_chunk",
    )
    router.add_api_route(
        "/callers/{caller_id}/knowledge-chunks/{chunk_id}",
        update_chunk,
        methods=["PATCH"],
        response_model=ChunkOut,
        operation_id="update_chunk",
    )
    router.add_api_route(
        "/callers/{caller_id}/knowledge/tasks/{task_id}",
        read_task,
        methods=["GET"],
        response_model=TaskOut,
        operation_id="read_task",
    )
    router.add_api_route(
        "/callers/{caller_id}/knowledge/tasks/{task_id}:retry",
        retry_task,
        methods=["POST"],
        status_code=202,
        response_model=TaskOut,
        operation_id="retry_task",
    )
    router.add_api_route(
        "/callers/{caller_id}/knowledge-retrieval:query",
        query_knowledge,
        methods=["POST"],
        response_model=RetrievalResponseOut,
        operation_id="query_knowledge",
    )
