"""RegistryService：模型/端点注册、route revision 发布与目录视图。

写命令的幂等记录、业务写入与 outbox 事件在同一事务提交；业务错误直接抛出并回滚，
不留下幂等记录；基础设施异常统一转为 ModelUnavailable，由事务回滚保证无残留。
读取只返回当前 caller 已发布路由的 alias。
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from ars.domains.model.domain.errors import (
    EndpointAlreadyExists,
    InvalidRequest,
    ModelAlreadyExists,
    ModelError,
    ModelUnavailable,
)
from ars.domains.model.domain.events import ROUTE_REVISION_PUBLISHED, alias_aggregate, model_event
from ars.domains.model.domain.scope import MODEL_ADMIN_SCOPE, MODEL_CALLER_SCOPE, CallerScope
from ars.domains.model.ports import Clock, ModelSession, RoutePublication, UnitOfWork

from .access import require_scopes
from .commands import PublishRoute, RegisterEndpoint, RegisterModel
from .idempotency import IdempotencyIdentity, execute_idempotent
from .route import load_snapshot, published_snapshots
from .unit_of_work import RegistryResult
from .views import capabilities_view, endpoint_view, model_list, model_view, route_revision_view

REGISTER_MODEL = "model.register_model"
REGISTER_ENDPOINT = "model.register_endpoint"
PUBLISH_ROUTE = "model.publish_route"

if TYPE_CHECKING:
    from ars.domains.model.api.auth import ModelPrincipal

_LOG = logging.getLogger(__name__)
_Action = Callable[[ModelSession, CallerScope], Awaitable[RegistryResult]]


class RegistryService:
    def __init__(self, *, uow: UnitOfWork, clock: Clock, idempotency_retention: timedelta) -> None:
        self._uow = uow
        self._clock = clock
        self._retention = idempotency_retention

    async def register_model(
        self, principal: ModelPrincipal, *, command: RegisterModel, idempotency_key: str
    ) -> RegistryResult:
        require_scopes(principal, MODEL_ADMIN_SCOPE)
        return await self._execute(
            principal,
            operation=REGISTER_MODEL,
            idempotency_key=idempotency_key,
            request=command.request_mapping(),
            action=lambda tx, scope: _insert_model(tx, scope, command),
        )

    async def register_endpoint(
        self, principal: ModelPrincipal, *, command: RegisterEndpoint, idempotency_key: str
    ) -> RegistryResult:
        require_scopes(principal, MODEL_ADMIN_SCOPE)
        return await self._execute(
            principal,
            operation=REGISTER_ENDPOINT,
            idempotency_key=idempotency_key,
            request=command.request_mapping(),
            action=lambda tx, scope: _insert_endpoint(tx, scope, command),
        )

    async def publish_route(
        self,
        principal: ModelPrincipal,
        *,
        alias: str,
        command: PublishRoute,
        idempotency_key: str,
    ) -> RegistryResult:
        require_scopes(principal, MODEL_ADMIN_SCOPE)
        request: dict[str, object] = {"alias": alias, **command.request_mapping()}
        return await self._execute(
            principal,
            operation=PUBLISH_ROUTE,
            idempotency_key=idempotency_key,
            request=request,
            action=lambda tx, scope: _publish(tx, scope, alias, command, now=self._clock.now()),
        )

    async def list_models(self, principal: ModelPrincipal) -> Mapping[str, object]:
        require_scopes(principal, MODEL_CALLER_SCOPE)
        async with self._uow(principal.caller) as tx:
            snapshots = await published_snapshots(tx, principal.caller)
        return model_list(
            (snapshot.revision.alias, snapshot.revision, snapshot.model.capabilities)
            for snapshot in snapshots
        )

    async def capabilities(self, principal: ModelPrincipal, *, alias: str) -> Mapping[str, object]:
        require_scopes(principal, MODEL_CALLER_SCOPE)
        async with self._uow(principal.caller) as tx:
            snapshot = await load_snapshot(tx, principal.caller, alias)
        return capabilities_view(
            alias=alias, revision=snapshot.revision.revision, model=snapshot.model
        )

    async def _execute(
        self,
        principal: ModelPrincipal,
        *,
        operation: str,
        idempotency_key: str,
        request: Mapping[str, object],
        action: _Action,
    ) -> RegistryResult:
        identity = IdempotencyIdentity.create(
            operation=operation,
            idempotency_key=idempotency_key,
            request=request,
            principal_digest=principal.principal_digest,
        )
        scope = principal.caller
        try:
            async with self._uow(scope) as tx:
                return await execute_idempotent(
                    tx,
                    scope,
                    identity,
                    lambda: action(tx, scope),
                    expires_at=self._clock.now() + self._retention,
                )
        except ModelError:
            raise
        except Exception as error:
            _LOG.warning(
                "model registry command %s is unavailable: %s",
                identity.operation,
                type(error).__name__,
            )
            raise ModelUnavailable() from error


async def _insert_model(
    tx: ModelSession, scope: CallerScope, command: RegisterModel
) -> RegistryResult:
    if await tx.registry.get_model(scope, command.model_id) is not None:
        raise ModelAlreadyExists()
    model = command.to_model()
    await tx.registry.insert_model(model)
    return RegistryResult(status_code=201, body=model_view(model), replayed=False)


async def _insert_endpoint(
    tx: ModelSession, scope: CallerScope, command: RegisterEndpoint
) -> RegistryResult:
    if await tx.registry.get_model(scope, command.model_id) is None:
        raise InvalidRequest("model_id references an unknown model")
    if await tx.registry.get_endpoint(scope, command.endpoint_id) is not None:
        raise EndpointAlreadyExists()
    endpoint = command.to_endpoint()
    await tx.registry.insert_endpoint(endpoint)
    return RegistryResult(status_code=201, body=endpoint_view(endpoint), replayed=False)


async def _publish(
    tx: ModelSession,
    scope: CallerScope,
    alias: str,
    command: PublishRoute,
    *,
    now: datetime,
) -> RegistryResult:
    if await tx.registry.get_model(scope, command.model_id) is None:
        raise InvalidRequest("model_id references an unknown model")
    for candidate in command.candidates:
        endpoint = await tx.registry.get_endpoint(scope, candidate.endpoint_id)
        if endpoint is None:
            raise InvalidRequest("candidates reference an unknown endpoint")
        if endpoint.model_id != command.model_id:
            raise InvalidRequest("candidates must belong to the route model")
        if endpoint.data_region != command.policy.data_region:
            raise InvalidRequest(
                "candidates must be located in the route policy data region",
                details={
                    "endpoint_id": candidate.endpoint_id,
                    "data_region": command.policy.data_region,
                },
            )
    existing = await tx.registry.get_alias(scope, alias)
    if existing is not None and existing.model_id != command.model_id:
        raise InvalidRequest("alias is already bound to a different model")
    revision = await tx.registry.publish_route(
        scope,
        RoutePublication(
            alias=alias,
            model_id=command.model_id,
            candidates=command.candidates,
            policy=command.policy,
            published_at=now,
        ),
    )
    await tx.events.append(
        model_event(
            scope,
            alias_aggregate(alias),
            ROUTE_REVISION_PUBLISHED,
            {
                "alias": alias,
                "revision": revision.revision,
                "candidate_count": len(revision.candidates),
            },
            occurred_at=now,
        )
    )
    return RegistryResult(status_code=201, body=route_revision_view(revision), replayed=False)
