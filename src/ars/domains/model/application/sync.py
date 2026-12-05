"""同步调用：tx1 幂等占位 + prepared invocation + started 事件；事务外路由与 provider 调用；
tx2 写入终态、渲染后的原响应与终态事件。

路由/admission/provider 阶段的 ModelError 在 tx2 以 renderer.render_error 持久化并作为结果返回；
任何 tx2 失败整体抛 ModelUnavailable，由事务回滚保证不留下部分写入。
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, cast

from ars.domains.model.domain.errors import (
    IdempotencyKeyRequired,
    ModelError,
    ModelUnavailable,
    UsageUnavailable,
)
from ars.domains.model.domain.events import (
    INVOCATION_COMPLETED,
    INVOCATION_FAILED,
    INVOCATION_STARTED,
)
from ars.domains.model.domain.models import InvocationStatus, ModelInvocation
from ars.domains.model.domain.scope import MODEL_CALLER_SCOPE, CallerScope
from ars.domains.model.ports import (
    AdmissionPort,
    CircuitPort,
    Clock,
    InvocationRenderer,
    RenderedResponse,
    UnitOfWork,
)
from ars.domains.model.providers.spi import ModelProviderSPI

from .access import require_scopes
from .commands import ChatCompletion, Embedding, Rerank
from .execution import (
    Attempt,
    Attempted,
    ExecutionPlan,
    ProviderCaller,
    chat_plan,
    embedding_plan,
    rerank_plan,
)
from .idempotency import (
    OPENAI_PREFIX,
    IdempotencyIdentity,
    claim_idempotency,
    replay_invocation,
    request_hash,
)
from .records import ProviderResult, Timing, failure, invocation_event, prepare
from .route import ResolvedRoute, RouteResolver, profile_filter, published_snapshots
from .unit_of_work import InvocationResult
from .views import openai_models_view

if TYPE_CHECKING:
    from ars.domains.model.api.auth import ModelPrincipal

    from .services import ServiceOptions

_LOG = logging.getLogger(__name__)
MODEL_CHAT = "model.chat_completions"
MODEL_EMBEDDINGS = "model.embeddings"
MODEL_RERANK = "model.rerank"
OPENAI_CHAT = f"{OPENAI_PREFIX}chat_completions"
OPENAI_EMBEDDINGS = f"{OPENAI_PREFIX}embeddings"


@dataclass(frozen=True, slots=True, kw_only=True)
class InvocationPlan[R: ProviderResult]:
    """一次调用的操作名、请求摘要、可选幂等身份与执行计划。"""

    operation: str
    request_hash: str
    identity: IdempotencyIdentity | None
    execution: ExecutionPlan[R]


@dataclass(frozen=True, slots=True)
class _Outcome:
    invocation: ModelInvocation
    rendered: RenderedResponse


@dataclass(slots=True, kw_only=True)
class InvocationService:
    """chat/embeddings/rerank 共用一条两阶段同步流程；无 Idempotency-Key 时跳过幂等记录。"""

    uow: UnitOfWork
    clock: Clock
    provider: ModelProviderSPI
    admission: AdmissionPort
    circuit: CircuitPort
    options: ServiceOptions
    _resolver: RouteResolver = field(init=False, repr=False)
    _caller: ProviderCaller = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._resolver = RouteResolver(uow=self.uow)
        self._caller = ProviderCaller(admission=self.admission, circuit=self.circuit)

    async def chat(
        self,
        principal: ModelPrincipal,
        *,
        command: ChatCompletion,
        idempotency_key: str | None,
        renderer: InvocationRenderer,
        request_mapping: Mapping[str, object] | None = None,
    ) -> InvocationResult:
        require_scopes(principal, MODEL_CALLER_SCOPE)
        execution = chat_plan(command, provider=self.provider, renderer=renderer)
        return await self._invoke(
            principal,
            plan=self._plan(
                principal,
                operation=OPENAI_CHAT if request_mapping is not None else MODEL_CHAT,
                request=_request(command.request_mapping(), request_mapping),
                idempotency_key=idempotency_key,
                execution=execution,
            ),
            renderer=renderer,
        )

    async def embeddings(
        self,
        principal: ModelPrincipal,
        *,
        command: Embedding,
        idempotency_key: str | None,
        renderer: InvocationRenderer,
        request_mapping: Mapping[str, object] | None = None,
    ) -> InvocationResult:
        require_scopes(principal, MODEL_CALLER_SCOPE)
        execution = embedding_plan(command, provider=self.provider, renderer=renderer)
        return await self._invoke(
            principal,
            plan=self._plan(
                principal,
                operation=OPENAI_EMBEDDINGS if request_mapping is not None else MODEL_EMBEDDINGS,
                request=_request(command.request_mapping(), request_mapping),
                idempotency_key=idempotency_key,
                execution=execution,
            ),
            renderer=renderer,
        )

    async def rerank(
        self,
        principal: ModelPrincipal,
        *,
        command: Rerank,
        idempotency_key: str | None,
        renderer: InvocationRenderer,
        request_mapping: Mapping[str, object] | None = None,
    ) -> InvocationResult:
        require_scopes(principal, MODEL_CALLER_SCOPE)
        execution = rerank_plan(command, provider=self.provider, renderer=renderer)
        return await self._invoke(
            principal,
            plan=self._plan(
                principal,
                operation=MODEL_RERANK,
                request=_request(command.request_mapping(), request_mapping),
                idempotency_key=idempotency_key,
                execution=execution,
            ),
            renderer=renderer,
        )

    async def list_openai_models(
        self, principal: ModelPrincipal, *, profile: str | None
    ) -> Mapping[str, object]:
        require_scopes(principal, MODEL_CALLER_SCOPE)
        wanted = profile_filter(profile)
        async with self.uow(principal.caller) as tx:
            snapshots = await published_snapshots(tx, principal.caller)
        return openai_models_view(
            [
                (snapshot.revision.alias, snapshot.revision.published_at)
                for snapshot in snapshots
                if wanted(snapshot.model.capabilities)
            ]
        )

    def _plan[R: ProviderResult](
        self,
        principal: ModelPrincipal,
        *,
        operation: str,
        request: Mapping[str, object],
        idempotency_key: str | None,
        execution: ExecutionPlan[R],
    ) -> InvocationPlan[R]:
        """原生命令必须带键；OpenAI profile 无键时跳过幂等，但 invocation 与事件照常记录。"""

        if idempotency_key is None and not operation.startswith(OPENAI_PREFIX):
            raise IdempotencyKeyRequired()
        identity = (
            None
            if idempotency_key is None
            else IdempotencyIdentity.create(
                operation=operation,
                idempotency_key=idempotency_key,
                request=request,
                principal_digest=principal.principal_digest,
            )
        )
        fingerprint = (
            request_hash(operation, request) if identity is None else identity.request_hash
        )
        return InvocationPlan(
            operation=operation, request_hash=fingerprint, identity=identity, execution=execution
        )

    async def _invoke[R: ProviderResult](
        self, principal: ModelPrincipal, *, plan: InvocationPlan[R], renderer: InvocationRenderer
    ) -> InvocationResult:
        scope = principal.caller
        opened = await self._open(scope, plan)
        if isinstance(opened, InvocationResult):
            return opened
        prepared = opened
        outcome = await self._run(scope, prepared, plan, renderer)
        try:
            return await self._complete(scope, outcome, plan.identity)
        except Exception as error:
            _LOG.warning(
                "model invocation %s could not be completed: %s",
                prepared.invocation_id,
                type(error).__name__,
            )
            raise ModelUnavailable() from error

    async def _open[R: ProviderResult](
        self, scope: CallerScope, plan: InvocationPlan[R]
    ) -> ModelInvocation | InvocationResult:
        """tx1：幂等占位、prepared invocation 与 started 事件；基础设施异常转为不可用。"""

        try:
            async with self.uow(scope) as tx:
                if plan.identity is not None:
                    stored = await claim_idempotency(tx, scope, plan.identity)
                    if stored is not None:
                        return replay_invocation(stored)
                prepared = prepare(
                    operation=plan.operation,
                    request_hash=plan.request_hash,
                    alias=plan.execution.alias,
                    created_at=self.clock.now(),
                )
                await tx.invocations.insert(prepared)
                await tx.events.append(invocation_event(scope, prepared, INVOCATION_STARTED, {}))
                if plan.identity is not None:
                    await tx.idempotency.put(
                        scope,
                        plan.identity.in_progress(
                            expires_at=prepared.created_at + self.options.in_progress_lease
                        ),
                    )
                return prepared
        except ModelError:
            raise
        except Exception as error:
            _LOG.warning("model invocation could not be opened: %s", type(error).__name__)
            raise ModelUnavailable() from error

    async def _run[R: ProviderResult](
        self,
        scope: CallerScope,
        prepared: ModelInvocation,
        plan: InvocationPlan[R],
        renderer: InvocationRenderer,
    ) -> _Outcome:
        """事务外执行；任何失败都转为终态 invocation 与渲染后的错误响应。"""

        execution = plan.execution
        started = self.clock.monotonic()
        route: ResolvedRoute | None = None
        attempted = Attempted()
        try:
            route = await self._resolver.resolve(scope, execution.alias, execution.requirements)
            execution.validate(route.snapshot.model)
            result, endpoint = await self._caller.call(
                scope, str(prepared.invocation_id), route, execution, attempted
            )
            timing = self._timing(started)
            attempt = Attempt(
                route=route,
                endpoint=endpoint,
                latency_ms=timing.latency_ms,
                completed_at=timing.completed_at,
            )
            invocation = execution.succeed(prepared, result, attempt)
            return _Outcome(invocation, self._render(renderer, execution, invocation, result))
        except ModelError as error:
            failed = failure(
                prepared, error, self._timing(started), route=route, endpoint=attempted.endpoint
            )
            return _Outcome(failed, renderer.render_error(error))
        except Exception as error:
            _LOG.warning(
                "model invocation %s ended as model_unavailable: %s",
                prepared.invocation_id,
                type(error).__name__,
            )
            unavailable = ModelUnavailable()
            failed = failure(
                prepared,
                unavailable,
                self._timing(started),
                route=route,
                endpoint=attempted.endpoint,
            )
            return _Outcome(failed, renderer.render_error(unavailable))

    def _render[R: ProviderResult](
        self,
        renderer: InvocationRenderer,
        execution: ExecutionPlan[R],
        invocation: ModelInvocation,
        result: R,
    ) -> RenderedResponse:
        """渲染器可按 profile 规则拒绝未知 usage（Embeddings）；此时上游事实仍是成功。"""

        try:
            return execution.render(invocation, result)
        except UsageUnavailable as error:
            return renderer.render_error(error)

    async def _complete(
        self, scope: CallerScope, outcome: _Outcome, identity: IdempotencyIdentity | None
    ) -> InvocationResult:
        invocation = outcome.invocation
        succeeded = invocation.status is InvocationStatus.SUCCEEDED
        async with self.uow(scope) as tx:
            await tx.invocations.complete(invocation)
            if identity is not None:
                await tx.idempotency.put(
                    scope,
                    identity.completed(
                        http_status=outcome.rendered.status_code,
                        headers=outcome.rendered.headers,
                        body=outcome.rendered.body,
                        expires_at=cast(datetime, invocation.completed_at)
                        + self.options.idempotency_retention,
                    ),
                )
            extra: dict[str, object] = {
                "status": invocation.status.value,
                "route_revision": invocation.route_revision,
                "latency_ms": invocation.latency_ms,
            }
            if succeeded:
                extra["usage_known"] = invocation.usage.known
            else:
                extra["error_code"] = invocation.error_code
            await tx.events.append(
                invocation_event(
                    scope,
                    invocation,
                    INVOCATION_COMPLETED if succeeded else INVOCATION_FAILED,
                    extra,
                )
            )
            return InvocationResult(
                status_code=outcome.rendered.status_code,
                body=outcome.rendered.body,
                headers=dict(outcome.rendered.headers),
                replayed=False,
            )

    def _timing(self, started: float) -> Timing:
        latency_ms = max(0, round((self.clock.monotonic() - started) * 1000))
        return Timing(latency_ms=latency_ms, completed_at=self.clock.now())


def _request(
    native: Mapping[str, object], supplied: Mapping[str, object] | None
) -> Mapping[str, object]:
    return native if supplied is None else supplied
