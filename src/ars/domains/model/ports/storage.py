"""模型域存储端口：同一事务会话内的注册表、调用、幂等与 outbox 仓储。"""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from ars.kernel.events.models import EventDraft

from ..domain.models import (
    IDENTIFIER,
    Model,
    ModelAlias,
    ModelEndpoint,
    ModelInvocation,
    RouteCandidate,
    RoutePolicy,
    RouteRevision,
    StoredResponse,
)
from ..domain.scope import CallerScope


@dataclass(frozen=True, slots=True, kw_only=True)
class RoutePublication:
    """发布 route revision 的输入；revision 号由仓储在同事务内按 alias 分配。"""

    alias: str
    model_id: str
    candidates: tuple[RouteCandidate, ...]
    policy: RoutePolicy
    published_at: datetime

    def __post_init__(self) -> None:
        for name in ("alias", "model_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
                raise ValueError(f"{name} is not a safe identifier")
        candidates = tuple(self.candidates)
        if not candidates or any(
            not isinstance(candidate, RouteCandidate) for candidate in candidates
        ):
            raise ValueError("candidates must be a non-empty tuple of RouteCandidate")
        object.__setattr__(self, "candidates", candidates)
        if not isinstance(self.policy, RoutePolicy):
            raise TypeError("policy must be a RoutePolicy")
        published_at = self.published_at
        if not isinstance(published_at, datetime) or published_at.tzinfo is None:
            raise ValueError("published_at must be timezone-aware")


@runtime_checkable
class RegistryRepository(Protocol):
    """caller 内的模型、端点、alias 与 route revision；跨 caller 资源与不存在的资源不可区分。

    写入方法不接收 scope：会话由 UnitOfWork(scope) 绑定并通过 RLS 限定；
    读取方法显式接收 scope 以便校验与会话一致。
    """

    async def insert_model(self, model: Model) -> None: ...

    async def get_model(self, scope: CallerScope, model_id: str) -> Model | None: ...

    async def list_models(self, scope: CallerScope) -> tuple[Model, ...]: ...

    async def insert_endpoint(self, endpoint: ModelEndpoint) -> None: ...

    async def get_endpoint(self, scope: CallerScope, endpoint_id: str) -> ModelEndpoint | None: ...

    async def list_endpoints(self, scope: CallerScope) -> tuple[ModelEndpoint, ...]: ...

    async def get_alias(self, scope: CallerScope, alias: str) -> ModelAlias | None: ...

    async def list_aliases(self, scope: CallerScope) -> tuple[ModelAlias, ...]: ...

    async def get_route_revision(
        self, scope: CallerScope, alias: str, revision: int
    ) -> RouteRevision | None: ...

    async def publish_route(
        self, scope: CallerScope, publication: RoutePublication
    ) -> RouteRevision:
        """同事务：alias 自动创建 + 行锁 + revision=max+1 + 更新 current_revision。"""
        ...


@runtime_checkable
class InvocationRepository(Protocol):
    async def insert(self, invocation: ModelInvocation) -> None: ...

    async def get(self, scope: CallerScope, invocation_id: UUID) -> ModelInvocation | None: ...

    async def complete(self, invocation: ModelInvocation) -> None:
        """CAS prepared→终态；命中 0 行抛 InvocationStateError。"""
        ...


@runtime_checkable
class IdempotencyStore(Protocol):
    """键空间 (scope, operation, key, principal_digest)。

    in_progress 记录以 expires_at 作为租约，put 为 INSERT；completed 记录 put 只 UPDATE
    in_progress 行；get 遇到租约过期的 in_progress 或保留期已过的 completed 时删除并返回 None。
    """

    async def lock(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> None: ...

    async def get(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> StoredResponse | None: ...

    async def put(self, scope: CallerScope, record: StoredResponse) -> None: ...


@runtime_checkable
class EventOutbox(Protocol):
    async def append(self, draft: EventDraft) -> int: ...


@runtime_checkable
class ModelSession(Protocol):
    """同一事务内绑定的仓储束；仓储绝不自行提交或回滚。"""

    @property
    def registry(self) -> RegistryRepository: ...

    @property
    def invocations(self) -> InvocationRepository: ...

    @property
    def idempotency(self) -> IdempotencyStore: ...

    @property
    def events(self) -> EventOutbox: ...


@runtime_checkable
class UnitOfWork(Protocol):
    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[ModelSession]: ...
