"""模型域原生 HTTP 端点（/api/v1，tags=model）：自包含鉴权依赖与统一 RFC 9457 错误映射。

未注册的 /model-responses、/model-batches 由框架自然 404；OpenAI-compatible profile v1 路由
位于 openai.router，两者由 ars.domains.model.api 的 router 统一组装。
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine, Mapping
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from ars.domains.model.api.dependencies import (
    Admin,
    AliasParam,
    IdempotencyKey,
    Principal,
    Services,
)
from ars.domains.model.api.errors import (
    REQUEST_ID_HEADER,
    ValidationProblem,
    problem_response,
    request_id,
    validation_details,
    validation_response,
)
from ars.domains.model.api.responses import (
    CapabilitiesView,
    ChatCompletionView,
    EmbeddingView,
    EndpointView,
    ModelList,
    ModelView,
    NativeRenderer,
    RerankView,
    RouteRevisionView,
)
from ars.domains.model.api.schemas import (
    ChatCompletionsIn,
    EmbeddingsIn,
    EndpointCreateIn,
    ModelCreateIn,
    RerankIn,
    RouteRevisionCreateIn,
)
from ars.domains.model.application.commands import (
    ChatCompletion,
    Embedding,
    ExecutionMode,
    PublishRoute,
    RegisterEndpoint,
    RegisterModel,
    Rerank,
)
from ars.domains.model.application.services import InvocationResult, RegistryResult
from ars.domains.model.domain.errors import ModelError
from ars.domains.model.domain.models import RouteCandidate, RoutePolicy
from ars.domains.model.providers.spi import ChatMessage


class ModelApiRoute(APIRoute):
    """把 ModelError 与请求校验错误转换为 problem 响应；其他异常不捕获。"""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            request_id_value = request_id(request.headers.get(REQUEST_ID_HEADER))
            try:
                return await original(request)
            except ModelError as error:
                return problem_response(error, request_id=request_id_value)
            except RequestValidationError as error:
                return validation_response(validation_details(error), request_id=request_id_value)
            except ValidationProblem as error:
                return validation_response(error.details, request_id=request_id_value)

        return handler


router = APIRouter(prefix="/api/v1", tags=["model"], route_class=ModelApiRoute)

_RENDERER = NativeRenderer()


def _registry(result: RegistryResult) -> JSONResponse:
    return JSONResponse(status_code=result.status_code, content=dict(result.body))


def _view(body: Mapping[str, object]) -> JSONResponse:
    return JSONResponse(status_code=200, content=body)


def _invocation(result: InvocationResult) -> Response:
    return Response(
        content=result.body, status_code=result.status_code, headers=dict(result.headers)
    )


@router.post(
    "/callers/{caller_id}/models",
    status_code=201,
    response_model=ModelView,
    operation_id="create_model",
)
async def create_model(
    principal: Admin, services: Services, idempotency_key: IdempotencyKey, body: ModelCreateIn
) -> JSONResponse:
    result = await services.registry.register_model(
        principal,
        command=RegisterModel(
            model_id=body.model_id,
            display_name=body.display_name,
            capabilities=body.capabilities.to_domain(),
            max_context_tokens=body.max_context_tokens,
            max_output_tokens=body.max_output_tokens,
        ),
        idempotency_key=idempotency_key,
    )
    return _registry(result)


@router.get(
    "/callers/{caller_id}/models",
    response_model=ModelList,
    operation_id="list_models",
)
async def list_models(principal: Principal, services: Services) -> JSONResponse:
    return _view(await services.registry.list_models(principal))


@router.get(
    "/callers/{caller_id}/models/{alias}/capabilities",
    response_model=CapabilitiesView,
    operation_id="get_model_capabilities",
)
async def get_model_capabilities(
    alias: AliasParam, principal: Principal, services: Services
) -> JSONResponse:
    return _view(await services.registry.capabilities(principal, alias=alias))


@router.post(
    "/callers/{caller_id}/models/{alias}/route-revisions",
    status_code=201,
    response_model=RouteRevisionView,
    operation_id="publish_route_revision",
)
async def publish_route_revision(
    alias: AliasParam,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
    body: RouteRevisionCreateIn,
) -> JSONResponse:
    result = await services.registry.publish_route(
        principal,
        alias=alias,
        command=PublishRoute(
            model_id=body.model_id,
            candidates=tuple(
                RouteCandidate(endpoint_id=entry.endpoint_id, weight=entry.weight)
                for entry in body.candidates
            ),
            policy=RoutePolicy(
                allow_failover=body.policy.allow_failover, data_region=body.policy.data_region
            ),
        ),
        idempotency_key=idempotency_key,
    )
    return _registry(result)


@router.post(
    "/callers/{caller_id}/model-endpoints",
    status_code=201,
    response_model=EndpointView,
    operation_id="create_model_endpoint",
)
async def create_model_endpoint(
    principal: Admin, services: Services, idempotency_key: IdempotencyKey, body: EndpointCreateIn
) -> JSONResponse:
    result = await services.registry.register_endpoint(
        principal,
        command=RegisterEndpoint(
            endpoint_id=body.endpoint_id,
            model_id=body.model_id,
            provider_model_id=body.provider_model_id,
            base_url=body.base_url,
            secret_ref=body.secret_ref,
            data_region=body.data_region,
        ),
        idempotency_key=idempotency_key,
    )
    return _registry(result)


@router.post(
    "/callers/{caller_id}/model-chat-completions",
    response_model=ChatCompletionView,
    operation_id="chat_completions",
)
async def chat_completions(
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
    body: ChatCompletionsIn,
) -> Response:
    stop: tuple[str, ...] | None = None
    if isinstance(body.stop, str):
        stop = (body.stop,)
    elif isinstance(body.stop, list):
        stop = tuple(body.stop)
    result = await services.invocations.chat(
        principal,
        command=ChatCompletion(
            alias=body.alias,
            execution_mode=ExecutionMode(body.execution_mode),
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
        ),
        idempotency_key=idempotency_key,
        renderer=_RENDERER,
    )
    return _invocation(result)


@router.post(
    "/callers/{caller_id}/model-embeddings",
    response_model=EmbeddingView,
    operation_id="embeddings",
)
async def embeddings(
    principal: Principal, services: Services, idempotency_key: IdempotencyKey, body: EmbeddingsIn
) -> Response:
    texts: tuple[str, ...] = (body.input,) if isinstance(body.input, str) else tuple(body.input)
    result = await services.invocations.embeddings(
        principal,
        command=Embedding(
            alias=body.alias,
            execution_mode=ExecutionMode(body.execution_mode),
            input=texts,
            dimensions=body.dimensions,
            encoding_format=body.encoding_format,
            user=body.user,
        ),
        idempotency_key=idempotency_key,
        renderer=_RENDERER,
    )
    return _invocation(result)


@router.post(
    "/callers/{caller_id}/model-rerank",
    response_model=RerankView,
    operation_id="rerank",
)
async def rerank(
    principal: Principal, services: Services, idempotency_key: IdempotencyKey, body: RerankIn
) -> Response:
    result = await services.invocations.rerank(
        principal,
        command=Rerank(
            alias=body.alias,
            execution_mode=ExecutionMode(body.execution_mode),
            query=body.query,
            documents=tuple(body.documents),
            top_n=body.top_n,
            user=None,
        ),
        idempotency_key=idempotency_key,
        renderer=_RENDERER,
    )
    return _invocation(result)
