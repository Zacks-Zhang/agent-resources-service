"""知识 API 的 HTTP 公共部分：路由类（错误映射）、响应构造与请求 → 命令转换。"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from ars.domains.knowledge.api.errors import (
    REQUEST_ID_HEADER,
    problem_response,
    request_id,
    validation_details,
)
from ars.domains.knowledge.api.schemas import RetrievalIn, RetrievalQueryIn, retrieval_mode_or_none
from ars.domains.knowledge.application.kb_commands import RetrievalSettings
from ars.domains.knowledge.application.retrieval import RetrievalRequest
from ars.domains.knowledge.application.tasks import task_location
from ars.domains.knowledge.application.unit_of_work import AcceptedTask, CommandResult
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    InvalidRequest,
    KnowledgeError,
)
from ars.domains.knowledge.domain.ports import MAX_PAGE_SIZE
from ars.domains.knowledge.domain.scope import CallerScope

__all__ = [
    "CursorQuery",
    "IndexRevisionQuery",
    "KnowledgeApiRoute",
    "LimitQuery",
    "accepted_response",
    "json_response",
    "retrieval_request",
    "retrieval_settings",
    "view_response",
]

CursorQuery = Annotated[str | None, Query(max_length=16384)]
IndexRevisionQuery = Annotated[int | None, Query(ge=1)]
LimitQuery = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)]


class KnowledgeApiRoute(APIRoute):
    """把 KnowledgeError 与请求校验错误转换为 problem 响应；其他异常不捕获。"""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            request_id_value = request_id(request.headers.get(REQUEST_ID_HEADER))
            try:
                return await original(request)
            except KnowledgeError as error:
                return problem_response(error, request_id=request_id_value)
            except RequestValidationError as error:
                return problem_response(
                    InvalidRequest(InvalidRequest.message),
                    request_id=request_id_value,
                    details=validation_details(error),
                )

        return handler


def json_response(result: CommandResult) -> JSONResponse:
    return JSONResponse(status_code=result.status_code, content=dict(result.body))


def view_response(body: dict[str, object], status_code: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=body)


def accepted_response(accepted: AcceptedTask, scope: CallerScope) -> JSONResponse:
    return JSONResponse(
        status_code=accepted.result.status_code,
        content=dict(accepted.result.body),
        headers={"Location": task_location(scope, accepted.task_id)},
    )


def retrieval_settings(body: RetrievalIn) -> RetrievalSettings:
    mode = retrieval_mode_or_none(body.retrieval_mode)
    if mode is None:
        raise CapabilityUnsupported("retrieval mode is not supported by the provider")
    return RetrievalSettings(retrieval_mode=mode, default_top_k=body.default_top_k)


def retrieval_request(body: RetrievalQueryIn) -> RetrievalRequest:
    filter_in = body.filter
    return RetrievalRequest(
        kb_ids=tuple(body.kb_ids),
        query=body.query,
        user=filter_in.user.model_dump() if filter_in.user is not None else None,
        agent=filter_in.agent.model_dump() if filter_in.agent is not None else None,
        session=filter_in.session.model_dump() if filter_in.session is not None else None,
        top_k=body.top_k,
        retrieval_mode=body.retrieval_mode,
        score_threshold=body.score_threshold,
        index_revision=body.index_revision,
        rerank=body.rerank,
    )
