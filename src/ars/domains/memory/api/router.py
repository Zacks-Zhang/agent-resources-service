"""记忆域 HTTP 端点（/api/v1，tags=memory）：自包含鉴权依赖与统一 RFC 9457 错误映射。"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute

from ars.domains.memory.api.dependencies import (
    Admin,
    EpisodeParam,
    IdempotencyKey,
    ItemParam,
    Principal,
    ResolveCommand,
    Services,
    SpaceParam,
    TaskParam,
)
from ars.domains.memory.api.errors import (
    REQUEST_ID_HEADER,
    problem_response,
    request_id,
    validation_details,
)
from ars.domains.memory.api.responses import (
    EpisodeOut,
    ExportDocumentOut,
    ItemOut,
    RevisionListOut,
    SearchPageOut,
    SpaceOut,
    TaskOut,
)
from ars.domains.memory.api.schemas import (
    EpisodeAppendIn,
    ExportIn,
    ForgetIn,
    ItemCreateIn,
    ItemDeleteIn,
    ItemPatchIn,
    SearchIn,
    SpaceCreateIn,
)
from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import (
    UNSET,
    ItemCreate,
    ItemPatch,
    ProvenanceSpec,
    Unset,
)
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.application.services import AcceptedTask
from ars.domains.memory.application.task_execution import task_location
from ars.domains.memory.application.unit_of_work import CommandResult
from ars.domains.memory.domain.errors import (
    EpisodeNotFound,
    InvalidRequest,
    MemoryError,
    TaskNotFound,
)
from ars.domains.memory.domain.scope import CallerScope


class MemoryApiRoute(APIRoute):
    """把 MemoryError 与请求校验错误转换为 problem 响应；其他异常不捕获。"""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            request_id_value = request_id(request.headers.get(REQUEST_ID_HEADER))
            try:
                return await original(request)
            except MemoryError as error:
                return problem_response(error, request_id=request_id_value)
            except RequestValidationError as error:
                return problem_response(
                    InvalidRequest(InvalidRequest.message),
                    request_id=request_id_value,
                    details=validation_details(error),
                )

        return handler


router = APIRouter(prefix="/api/v1", tags=["memory"], route_class=MemoryApiRoute)


def _json(result: CommandResult) -> JSONResponse:
    return JSONResponse(status_code=result.status_code, content=dict(result.body))


def _view(body: dict[str, object]) -> JSONResponse:
    return JSONResponse(status_code=200, content=body)


def _accepted(accepted: AcceptedTask, scope: CallerScope) -> JSONResponse:
    return JSONResponse(
        status_code=accepted.result.status_code,
        content=dict(accepted.result.body),
        headers={"Location": task_location(scope, accepted.task.task_id)},
    )


def _provided[T](value: T | None, name: str, provided: set[str]) -> T | Unset:
    if name not in provided:
        return UNSET
    if value is None:
        raise InvalidRequest(f"{name} must not be null")
    return value


def _patch_command(body: ItemPatchIn) -> ItemPatch:
    provided = body.model_fields_set
    return ItemPatch(
        expected_revision=body.expected_revision,
        reason=body.reason,
        content=_provided(body.content, "content", provided),
        valid_from=_provided(body.valid_from, "valid_from", provided),
        valid_until=(body.valid_until if "valid_until" in provided else UNSET),
        importance=_provided(body.importance, "importance", provided),
    )


@router.post(
    "/callers/{caller_id}/memory-spaces",
    status_code=201,
    response_model=SpaceOut,
    operation_id="create_space",
)
async def create_space(
    body: SpaceCreateIn, principal: Admin, services: Services, idempotency_key: IdempotencyKey
) -> JSONResponse:
    result = await services.spaces.create(
        principal,
        space_id=body.space_id,
        retention_days=body.retention_days,
        idempotency_key=idempotency_key,
    )
    return _json(result)


@router.get(
    "/callers/{caller_id}/memory-spaces/{space_id}",
    response_model=SpaceOut,
    operation_id="read_space",
)
async def read_space(
    space_id: SpaceParam, principal: Principal, services: Services
) -> JSONResponse:
    return _view(await services.spaces.get(principal, space_id))


@router.post(
    "/callers/{caller_id}/memory-spaces/{space_id}/episodes",
    status_code=201,
    response_model=EpisodeOut,
    operation_id="append_episode",
)
async def append_episode(
    space_id: SpaceParam,
    body: EpisodeAppendIn,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> JSONResponse:
    command = EpisodeAppend(
        space_id=space_id,
        actor_kind=body.actor.kind,
        actor_ref=body.actor.ref,
        occurred_at=body.occurred_at,
        source_ref=body.source_ref,
        sensitivity=body.sensitivity,
        content=body.content,
    )
    return _json(
        await services.episodes.append(principal, command, idempotency_key=idempotency_key)
    )


@router.get(
    "/callers/{caller_id}/memory-spaces/{space_id}/episodes/{episode_id}",
    response_model=EpisodeOut,
    operation_id="read_episode",
)
async def read_episode(
    space_id: SpaceParam, episode_id: EpisodeParam, principal: Principal, services: Services
) -> JSONResponse:
    view = await services.episodes.get(principal, episode_id)
    if view["space_id"] != space_id:
        raise EpisodeNotFound()
    return _view(view)


@router.post(
    "/callers/{caller_id}/memory-items",
    status_code=201,
    response_model=ItemOut,
    operation_id="create_item",
)
async def create_item(
    body: ItemCreateIn, principal: Principal, services: Services, idempotency_key: IdempotencyKey
) -> JSONResponse:
    command = ItemCreate(
        space_id=body.space_id,
        kind=body.kind,
        content=body.content,
        valid_from=body.valid_from,
        valid_until=body.valid_until,
        importance=body.importance,
        provenance=tuple(
            ProvenanceSpec(
                source_kind=entry.source_kind,
                source_ref=entry.source_ref,
                episode_id=entry.episode_id,
            )
            for entry in body.provenance
        ),
    )
    return _json(await services.items.create(principal, command, idempotency_key=idempotency_key))


@router.get(
    "/callers/{caller_id}/memory-items/{item_id}",
    response_model=ItemOut,
    operation_id="read_item",
)
async def read_item(item_id: UUID, principal: Principal, services: Services) -> JSONResponse:
    return _view(await services.items.get(principal, item_id))


@router.patch(
    "/callers/{caller_id}/memory-items/{item_id}",
    response_model=ItemOut,
    operation_id="patch_item",
)
async def patch_item(
    item_id: ItemParam,
    body: ItemPatchIn,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> JSONResponse:
    result = await services.items.patch(
        principal, item_id, _patch_command(body), idempotency_key=idempotency_key
    )
    return _json(result)


@router.delete(
    "/callers/{caller_id}/memory-items/{item_id}",
    response_model=ItemOut,
    operation_id="delete_item",
)
async def delete_item(
    item_id: ItemParam,
    body: ItemDeleteIn,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> JSONResponse:
    result = await services.items.delete(
        principal, item_id, reason=body.reason, idempotency_key=idempotency_key
    )
    return _json(result)


@router.get(
    "/callers/{caller_id}/memory-items/{item_id}/revisions",
    response_model=RevisionListOut,
    operation_id="read_revisions",
)
async def read_revisions(item_id: UUID, principal: Admin, services: Services) -> JSONResponse:
    return _view(await services.items.revisions(principal, item_id))


@router.post(
    "/callers/{caller_id}/memory-items/{item_id}/revisions/{revision}:resolve",
    response_model=ItemOut,
    operation_id="resolve_revision",
)
async def resolve_revision(
    item_id: ItemParam,
    command: ResolveCommand,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> JSONResponse:
    return _json(
        await services.items.resolve(principal, item_id, command, idempotency_key=idempotency_key)
    )


@router.post(
    "/callers/{caller_id}/memory-search:query",
    response_model=SearchPageOut,
    operation_id="search_memory",
)
async def search_memory(body: SearchIn, principal: Principal, services: Services) -> JSONResponse:
    command = SearchRequest(
        space_id=body.space_id,
        as_of=body.as_of,
        valid_only=body.valid_only,
        top_k=body.top_k,
        query=body.query,
        kind=body.kind,
        user=body.user.model_dump() if body.user is not None else None,
        agent=body.agent.model_dump() if body.agent is not None else None,
        session=body.session.model_dump() if body.session is not None else None,
    )
    return _view(await services.search.search(principal, command))


@router.post(
    "/callers/{caller_id}/memory-spaces/{space_id}:forget",
    status_code=202,
    response_model=TaskOut,
    operation_id="forget_space",
)
async def forget_space(
    space_id: SpaceParam,
    body: ForgetIn,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> JSONResponse:
    accepted = await services.consolidation.forget(
        principal, space_id=space_id, reason=body.reason, idempotency_key=idempotency_key
    )
    return _accepted(accepted, principal.caller)


@router.post(
    "/callers/{caller_id}/memory-spaces/{space_id}:export",
    status_code=202,
    response_model=TaskOut,
    operation_id="export_space",
)
async def export_space(
    space_id: SpaceParam,
    body: ExportIn,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> JSONResponse:
    accepted = await services.consolidation.export(
        principal, space_id=space_id, max_items=body.max_items, idempotency_key=idempotency_key
    )
    return _accepted(accepted, principal.caller)


@router.get(
    "/callers/{caller_id}/memory/tasks/{task_id}",
    response_model=TaskOut,
    operation_id="read_task",
)
async def read_task(task_id: TaskParam, principal: Principal, services: Services) -> JSONResponse:
    task = await services.consolidation.task(principal, task_id)
    if task is None:
        raise TaskNotFound()
    return _view(task)


@router.get(
    "/callers/{caller_id}/memory/tasks/{task_id}/export",
    response_model=ExportDocumentOut,
    operation_id="read_export",
    responses={403: {"description": "export download requires memory:admin"}},
)
async def read_export(task_id: TaskParam, principal: Admin, services: Services) -> JSONResponse:
    return _view(await services.consolidation.export_artifact(principal, task_id))
