"""同步调用的执行计划：按候选顺序经 admission 调用 provider，处理熔断、故障转移与结果映射。

仅当 ProviderError 确认未发送、route policy 允许且仍有候选时才切换下一候选；请求可能已发往上游
后任何失败都不切换。direct-model 没有隐式重试，端到端最多尝试次数等于候选数。
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from ars.domains.model.domain.errors import (
    CircuitOpen,
    InvalidConfig,
    InvalidUpstreamResponse,
    ModelError,
    OutcomeUnknown,
    UnsupportedDimensions,
    UpstreamFailed,
)
from ars.domains.model.domain.models import Model, ModelEndpoint, ModelInvocation
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import (
    AdmissionPort,
    AdmissionRequest,
    CircuitPort,
    InvocationRenderer,
    RenderedResponse,
)
from ars.domains.model.providers.spi import (
    ChatRequest,
    ChatResult,
    EmbeddingRequest,
    EmbeddingResult,
    EndpointBinding,
    ModelProviderSPI,
    ProviderContext,
    ProviderError,
    ProviderErrorCode,
    RerankRequest,
    RerankResult,
)

from .commands import ChatCompletion, Embedding, Rerank
from .records import Attempt, ProviderResult, succeed_chat, succeed_plain
from .route import ResolvedRoute, RouteRequirements, check_completion_tokens, requirements

_TRANSPORT = frozenset({ProviderErrorCode.TIMEOUT, ProviderErrorCode.TRANSPORT_FAILURE})
_UNREACHABLE = _TRANSPORT | {ProviderErrorCode.REQUEST_TOO_LARGE}
_INVALID_RESPONSE = frozenset(
    {ProviderErrorCode.INVALID_RESPONSE, ProviderErrorCode.RESPONSE_TOO_LARGE}
)
_INVALID_CONFIG = frozenset(
    {
        ProviderErrorCode.POLICY_DENIED,
        ProviderErrorCode.INVALID_CONFIG,
        ProviderErrorCode.SECRET_UNAVAILABLE,
    }
)


class UpstreamUnreachable(UpstreamFailed):
    """确认未发送到上游的传输失败：重试同一请求是安全的。"""

    retryable = True
    message = "the upstream model endpoint could not be reached before the request was sent"


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionPlan[R: ProviderResult]:
    """一种操作的路由需求、上游调用、admission 预算、终态构造与协议渲染。"""

    alias: str
    requirements: RouteRequirements
    validate: Callable[[Model], None]
    invoke: Callable[[EndpointBinding, ProviderContext], Awaitable[R]]
    max_tokens: Callable[[Model], int]
    succeed: Callable[[ModelInvocation, R, Attempt], ModelInvocation]
    render: Callable[[ModelInvocation, R], RenderedResponse]


@dataclass
class Attempted:
    """最近一次实际尝试（admission 或 provider 调用）的候选端点，供失败记录填写实际路由。"""

    endpoint: ModelEndpoint | None = None


class ProviderCaller:
    """熔断打开的候选跳过；全部打开时按最短剩余冷却时间返回 CircuitOpen。

    半开探测只有真正触达上游才反馈熔断器：admission 拒绝或 provider 抛出非 ProviderError 时
    请求未发出，先释放探测权再原样抛出，避免探测权被占住而永久卡死。
    """

    def __init__(self, *, admission: AdmissionPort, circuit: CircuitPort) -> None:
        self._admission = admission
        self._circuit = circuit

    async def call[R: ProviderResult](
        self,
        scope: CallerScope,
        request_id: str,
        route: ResolvedRoute,
        plan: ExecutionPlan[R],
        attempted: Attempted,
    ) -> tuple[R, ModelEndpoint]:
        endpoints = route.endpoints
        blocked: list[int] = []
        for index, endpoint in enumerate(endpoints):
            if not self._circuit.allows(scope, endpoint.endpoint_id):
                blocked.append(self._circuit.retry_after_ms(scope, endpoint.endpoint_id) or 1)
                continue
            attempted.endpoint = endpoint
            try:
                lease = await self._admission.admit(
                    AdmissionRequest(
                        scope=scope,
                        alias=plan.alias,
                        endpoint_id=endpoint.endpoint_id,
                        provider_account=endpoint.provider_account,
                        model_id=route.snapshot.model.model_id,
                        request_id=request_id,
                        max_completion_tokens=plan.max_tokens(route.snapshot.model),
                        deadline=None,
                    )
                )
            except Exception:
                self._circuit.abort_probe(scope, endpoint.endpoint_id)
                raise
            try:
                result = await plan.invoke(_binding(endpoint), _context(scope, request_id))
            except ProviderError as error:
                await self._circuit.record_failure(scope, endpoint.endpoint_id, sent=error.sent)
                failover = (
                    not error.sent
                    and route.snapshot.revision.policy.allow_failover
                    and index < len(endpoints) - 1
                )
                if failover:
                    continue
                raise map_provider_error(error) from None
            except Exception:
                self._circuit.abort_probe(scope, endpoint.endpoint_id)
                raise
            finally:
                await lease.release()
            await self._circuit.record_success(scope, endpoint.endpoint_id)
            return result, endpoint
        raise CircuitOpen(retry_after_ms=min(blocked))


def chat_plan(
    command: ChatCompletion,
    *,
    provider: ModelProviderSPI,
    renderer: InvocationRenderer,
) -> ExecutionPlan[ChatResult]:
    requested = command.max_completion_tokens
    return ExecutionPlan(
        alias=command.alias,
        requirements=requirements("chat"),
        validate=lambda model: check_completion_tokens(requested, model),
        invoke=lambda binding, context: provider.invoke_chat(
            binding=binding, request=chat_request(command), context=context
        ),
        max_tokens=lambda model: model.max_output_tokens if requested is None else requested,
        succeed=succeed_chat,
        render=renderer.render_chat,
    )


def embedding_plan(
    command: Embedding,
    *,
    provider: ModelProviderSPI,
    renderer: InvocationRenderer,
) -> ExecutionPlan[EmbeddingResult]:
    dimensions = command.dimensions
    return ExecutionPlan(
        alias=command.alias,
        requirements=requirements("embedding"),
        validate=lambda model: reject_dimensions(dimensions),
        invoke=lambda binding, context: provider.embed(
            binding=binding,
            request=EmbeddingRequest(
                input=command.input,
                dimensions=dimensions,
                encoding_format=command.encoding_format,
            ),
            context=context,
        ),
        max_tokens=lambda model: model.max_output_tokens,
        succeed=succeed_plain,
        render=lambda invocation, result: renderer.render_embeddings(
            invocation, result, encoding_format=command.encoding_format
        ),
    )


def rerank_plan(
    command: Rerank,
    *,
    provider: ModelProviderSPI,
    renderer: InvocationRenderer,
) -> ExecutionPlan[RerankResult]:
    return ExecutionPlan(
        alias=command.alias,
        requirements=requirements("rerank"),
        validate=lambda model: None,
        invoke=lambda binding, context: provider.rerank(
            binding=binding,
            request=RerankRequest(
                query=command.query, documents=command.documents, top_n=command.top_n
            ),
            context=context,
        ),
        max_tokens=lambda model: model.max_output_tokens,
        succeed=succeed_plain,
        render=renderer.render_rerank,
    )


def reject_dimensions(dimensions: int | None) -> None:
    """v1 registry 没有可变维度声明，任何显式 dimensions 在发送上游前拒绝。"""

    if dimensions is not None:
        raise UnsupportedDimensions()


def map_provider_error(error: ProviderError) -> ModelError:
    """脱敏映射：已发送且结果不明→outcome_unknown；未发送的配置/传输问题分别归类。"""

    if error.code is ProviderErrorCode.SECRET_REFLECTION:
        return InvalidUpstreamResponse()
    if error.outcome_unknown or (error.sent and error.code in _TRANSPORT):
        return OutcomeUnknown()
    if error.code in _INVALID_RESPONSE:
        return InvalidUpstreamResponse()
    if error.code in _INVALID_CONFIG:
        return InvalidConfig()
    if not error.sent and error.code in _UNREACHABLE:
        return UpstreamUnreachable()
    return UpstreamFailed()


def chat_request(command: ChatCompletion) -> ChatRequest:
    return ChatRequest(
        messages=command.messages,
        max_completion_tokens=command.max_completion_tokens,
        temperature=command.temperature,
        top_p=command.top_p,
        frequency_penalty=command.frequency_penalty,
        presence_penalty=command.presence_penalty,
        stop=command.stop,
        user=command.user,
    )


def _binding(endpoint: ModelEndpoint) -> EndpointBinding:
    return EndpointBinding(
        endpoint_id=endpoint.endpoint_id,
        provider_model_id=endpoint.provider_model_id,
        base_url=endpoint.base_url,
        secret_ref=endpoint.secret_ref,
        data_region=endpoint.data_region,
    )


def _context(scope: CallerScope, request_id: str) -> ProviderContext:
    return ProviderContext(
        tenant_id=scope.tenant_id,
        caller_id=scope.caller_id,
        request_id=request_id,
        deadline=None,
    )
