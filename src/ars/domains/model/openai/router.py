"""OpenAI-compatible profile v1 路由（/openai/v1）：非流式 Chat Completions、Embeddings 与模型列表。

兼容入口只是同一 application contract 的协议适配器：认证来自 Authorization: Bearer 或
X-ARS-Caller-Scope 携带的 caller scope 令牌，路径与请求体都不能切换 caller；请求体以严格 JSON
解析（重复键、非对象、NaN 均拒绝）并逐字段按冻结矩阵校验。其他 /openai/v1/* 一律 404。
"""

from __future__ import annotations

import json
from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import ValidationError

from ars.domains.mcp.api.auth import SCOPE_HEADER
from ars.domains.model.api.auth import ModelPrincipal
from ars.domains.model.api.dependencies import Services, authenticator
from ars.domains.model.application.commands import ChatCompletion, Embedding, ExecutionMode
from ars.domains.model.application.services import InvocationResult
from ars.domains.model.domain.errors import (
    AuthenticationRequired,
    InvalidRequest,
    ModelError,
    PermissionDenied,
)
from ars.domains.model.domain.models import IDEMPOTENCY_KEY
from ars.domains.model.domain.scope import MODEL_CALLER_SCOPE
from ars.domains.model.openai.errors import (
    RequestTooLarge,
    error_response,
    unsupported_endpoint_response,
)
from ars.domains.model.openai.responses import (
    OpenAIChatCompletion,
    OpenAIEmbeddingList,
    OpenAIModelList,
    OpenAIREnderer,
)
from ars.domains.model.openai.schemas import (
    MAX_BODY_BYTES,
    ChatCompletionsIn,
    EmbeddingsIn,
    request_error,
)
from ars.domains.model.providers.spi import ChatMessage

_KEY_PATTERN = "[A-Za-z0-9._:-]{1,255}"
_BEARER = "bearer"
_ALL_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
_RENDERED = OpenAIREnderer()


class OpenAIApiRoute(APIRoute):
    """把 ModelError 与请求校验错误转换为 OpenAI error envelope；其他异常不捕获。"""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                return await original(request)
            except ModelError as error:
                return error_response(error)
            except RequestValidationError as error:
                return error_response(request_error(error))

        return handler


router = APIRouter(prefix="/openai/v1", tags=["model-openai"], route_class=OpenAIApiRoute)


async def require_openai_caller(request: Request) -> ModelPrincipal:
    """Bearer 优先，其次 X-ARS-Caller-Scope；令牌必须绑定唯一 caller 且含 model:caller。"""

    authorization = request.headers.get("authorization")
    if authorization is None:
        token = request.headers.get(SCOPE_HEADER)
    else:
        scheme, _, credential = authorization.partition(" ")
        if scheme.lower() != _BEARER or not credential:
            raise AuthenticationRequired("bearer token is malformed")
        token = credential
    if token is None:
        raise AuthenticationRequired("authentication is required")
    principal = await authenticator(request).authenticate(scope_header=token, caller_id=None)
    if MODEL_CALLER_SCOPE not in principal.scopes:
        raise PermissionDenied()
    return principal


def _optional_idempotency_key(
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> str | None:
    """可选 header；出现时必须匹配 ^[A-Za-z0-9._:-]{1,255}$，否则 400 invalid_request。"""

    if idempotency_key is not None and IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
        raise InvalidRequest(
            f"Idempotency-Key must match {_KEY_PATTERN}", details={"param": "idempotency_key"}
        )
    return idempotency_key


OpenAICaller = Annotated[ModelPrincipal, Depends(require_openai_caller)]
OptionalIdempotencyKey = Annotated[str | None, Depends(_optional_idempotency_key)]


async def _json_object(request: Request) -> dict[str, object]:
    """严格解析：重复键、非对象、NaN/Infinity 与非法 JSON 均 400；超过 1 MiB 413。"""

    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise RequestTooLarge()
    raw = await request.body()
    if len(raw) > MAX_BODY_BYTES:
        raise RequestTooLarge()
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise InvalidRequest("request body must be a valid JSON object") from None
    if not isinstance(document, dict):
        raise InvalidRequest("request body must be a JSON object")
    return document


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate key")
        document[key] = value
    return document


def _reject_constant(value: str) -> object:
    raise ValueError(f"non-finite number {value}")


def _chat_command(body: ChatCompletionsIn) -> ChatCompletion:
    stop: tuple[str, ...] | None = None
    if isinstance(body.stop, str):
        stop = (body.stop,)
    elif isinstance(body.stop, list):
        stop = tuple(body.stop)
    return ChatCompletion(
        alias=body.model,
        execution_mode=ExecutionMode.SYNC,
        messages=tuple(
            ChatMessage(role=message.role, content=message.content) for message in body.messages
        ),
        max_completion_tokens=body.max_completion_tokens,
        temperature=body.temperature,
        top_p=body.top_p,
        frequency_penalty=body.frequency_penalty,
        presence_penalty=body.presence_penalty,
        stop=stop,
        user=body.user,
    )


def _invocation(result: InvocationResult) -> Response:
    return Response(
        content=result.body, status_code=result.status_code, headers=dict(result.headers)
    )


@router.post(
    "/chat/completions",
    operation_id="openai_chat_completions",
    response_model=OpenAIChatCompletion,
)
async def chat_completions(
    request: Request,
    principal: OpenAICaller,
    services: Services,
    idempotency_key: OptionalIdempotencyKey,
) -> Response:
    document = await _json_object(request)
    try:
        body = ChatCompletionsIn.model_validate(document)
    except ValidationError as error:
        raise request_error(error) from None
    result = await services.invocations.chat(
        principal,
        command=_chat_command(body),
        idempotency_key=idempotency_key,
        renderer=_RENDERED,
        request_mapping=document,
    )
    return _invocation(result)


@router.post("/embeddings", operation_id="openai_embeddings", response_model=OpenAIEmbeddingList)
async def embeddings(
    request: Request,
    principal: OpenAICaller,
    services: Services,
    idempotency_key: OptionalIdempotencyKey,
) -> Response:
    document = await _json_object(request)
    try:
        body = EmbeddingsIn.model_validate(document)
    except ValidationError as error:
        raise request_error(error) from None
    texts: tuple[str, ...] = (body.input,) if isinstance(body.input, str) else tuple(body.input)
    result = await services.invocations.embeddings(
        principal,
        command=Embedding(
            alias=body.model,
            execution_mode=ExecutionMode.SYNC,
            input=texts,
            dimensions=body.dimensions,
            encoding_format=body.encoding_format,
            user=body.user,
        ),
        idempotency_key=idempotency_key,
        renderer=_RENDERED,
        request_mapping=document,
    )
    return _invocation(result)


@router.get("/models", operation_id="openai_list_models", response_model=OpenAIModelList)
async def list_models(
    request: Request, principal: OpenAICaller, services: Services
) -> JSONResponse:
    profile = request.query_params.get("profile")
    body = await services.invocations.list_openai_models(principal, profile=profile)
    return JSONResponse(status_code=200, content=dict(body))


@router.api_route("/{rest:path}", methods=_ALL_METHODS, include_in_schema=False)
async def unsupported_endpoint(rest: str) -> Response:
    del rest
    return unsupported_endpoint_response()
