"""知识域 HTTP 入口：知识库、能力与 index revision 端点，并聚合文档/任务子路由。"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import Response

from ars.domains.knowledge.api import document_routes, task_routes
from ars.domains.knowledge.api.dependencies import (
    Admin,
    IdempotencyKey,
    KbParam,
    Principal,
    Services,
)
from ars.domains.knowledge.api.http import (
    CursorQuery,
    KnowledgeApiRoute,
    LimitQuery,
    json_response,
    retrieval_settings,
    view_response,
)
from ars.domains.knowledge.api.responses import (
    CapabilitiesOut,
    IndexRevisionListOut,
    IndexRevisionOut,
    KnowledgeBaseListOut,
    KnowledgeBaseOut,
)
from ars.domains.knowledge.api.schemas import (
    IndexRevisionCreateIn,
    KnowledgeBaseCreateIn,
    KnowledgeBasePatchIn,
)
from ars.domains.knowledge.application.kb_commands import (
    KnowledgeBaseCreate,
    KnowledgeBasePatch,
)
from ars.domains.knowledge.domain.ports import DEFAULT_PAGE_SIZE

router = APIRouter(prefix="/api/v1", tags=["knowledge"], route_class=KnowledgeApiRoute)

_BASES = "/callers/{caller_id}/knowledge-bases"


@router.get(
    "/callers/{caller_id}/knowledge-capabilities",
    response_model=CapabilitiesOut,
    operation_id="read_capabilities",
)
async def read_capabilities(principal: Principal, services: Services) -> Response:
    return view_response(await services.bases.capabilities(principal))


@router.post(
    _BASES,
    status_code=201,
    response_model=KnowledgeBaseOut,
    operation_id="create_knowledge_base",
)
async def create_knowledge_base(
    body: KnowledgeBaseCreateIn,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    command = KnowledgeBaseCreate(
        name=body.name,
        retrieval=retrieval_settings(body.retrieval),
        index_config=body.index_config.to_config(),
    )
    return json_response(
        await services.bases.create(principal, command, idempotency_key=idempotency_key)
    )


@router.get(
    _BASES,
    response_model=KnowledgeBaseListOut,
    operation_id="list_knowledge_bases",
)
async def list_knowledge_bases(
    principal: Principal,
    services: Services,
    limit: LimitQuery = DEFAULT_PAGE_SIZE,
    cursor: CursorQuery = None,
) -> Response:
    return view_response(await services.bases.list(principal, limit=limit, cursor=cursor))


@router.get(
    _BASES + "/{kb_id}",
    response_model=KnowledgeBaseOut,
    operation_id="read_knowledge_base",
)
async def read_knowledge_base(kb_id: KbParam, principal: Principal, services: Services) -> Response:
    return view_response(await services.bases.get(principal, kb_id))


@router.patch(
    _BASES + "/{kb_id}",
    response_model=KnowledgeBaseOut,
    operation_id="patch_knowledge_base",
)
async def patch_knowledge_base(
    kb_id: KbParam,
    body: KnowledgeBasePatchIn,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    command = KnowledgeBasePatch(
        expected_revision=body.expected_revision,
        name=body.name,
        retrieval=None if body.retrieval is None else retrieval_settings(body.retrieval),
    )
    return json_response(
        await services.bases.patch(principal, kb_id, command, idempotency_key=idempotency_key)
    )


@router.delete(
    _BASES + "/{kb_id}",
    response_model=KnowledgeBaseOut,
    operation_id="delete_knowledge_base",
)
async def delete_knowledge_base(
    kb_id: KbParam, principal: Admin, services: Services, idempotency_key: IdempotencyKey
) -> Response:
    return json_response(
        await services.bases.delete(principal, kb_id, idempotency_key=idempotency_key)
    )


@router.get(
    _BASES + "/{kb_id}/capabilities",
    response_model=CapabilitiesOut,
    operation_id="read_knowledge_base_capabilities",
)
async def read_knowledge_base_capabilities(
    kb_id: KbParam, principal: Principal, services: Services
) -> Response:
    return view_response(await services.bases.capabilities(principal, kb_id))


@router.post(
    _BASES + "/{kb_id}/index-revisions",
    status_code=201,
    response_model=IndexRevisionOut,
    operation_id="create_index_revision",
)
async def create_index_revision(
    kb_id: KbParam,
    body: IndexRevisionCreateIn,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    return json_response(
        await services.bases.create_index_revision(
            principal, kb_id, body.index_config.to_config(), idempotency_key=idempotency_key
        )
    )


@router.get(
    _BASES + "/{kb_id}/index-revisions",
    response_model=IndexRevisionListOut,
    operation_id="list_index_revisions",
)
async def list_index_revisions(
    kb_id: KbParam, principal: Principal, services: Services
) -> Response:
    return view_response(await services.bases.list_index_revisions(principal, kb_id))


document_routes.register(router)
task_routes.register(router)
