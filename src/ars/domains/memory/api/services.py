"""组合根：用基础设施与 providers 装配 MemoryServices（api 可依赖三者）。"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.memory.api.auth import AUDIENCE, ActorVerifier, KernelActorVerifier
from ars.domains.memory.application.services import (
    ApplicationMemoryServices,
    MemoryServices,
    ServiceOptions,
)
from ars.domains.memory.application.task_authorization import TaskAuthorizer
from ars.domains.memory.domain.ports import Clock, ExternalCleanupPort, SearchCache
from ars.domains.memory.infrastructure import InMemorySearchCache, PostgresMemoryUnitOfWork
from ars.domains.memory.providers.external import NoExternalMemoryProvider

__all__ = ["MemoryServiceDependencies", "build_services"]


@dataclass(frozen=True, slots=True)
class MemoryServiceDependencies:
    """组装记忆服务所需的全部端口；cache/external/actor_verifier 缺省时使用内置实现。

    audience 是默认 KernelActorVerifier 的固定受众；提供 actor_verifier 时以其为准。
    """

    factory: async_sessionmaker[AsyncSession]
    clock: Clock
    cache: SearchCache | None = None
    external: ExternalCleanupPort | None = None
    actor_verifier: ActorVerifier | None = None
    authorizer: TaskAuthorizer | None = None
    audience: str = AUDIENCE
    schedule_background: bool = True


def build_services(deps: MemoryServiceDependencies) -> MemoryServices:
    """用真实端口组装应用服务；router 只依赖返回的协议。"""

    cache = deps.cache if deps.cache is not None else InMemorySearchCache(max_entries=1024)
    external = deps.external if deps.external is not None else NoExternalMemoryProvider()
    verifier = (
        deps.actor_verifier
        if deps.actor_verifier is not None
        else KernelActorVerifier.from_factory(deps.factory, audience=deps.audience)
    )
    return ApplicationMemoryServices(
        uow=PostgresMemoryUnitOfWork(deps.factory),
        clock=deps.clock,
        cache=cache,
        external=external,
        options=ServiceOptions(
            actor_verifier=verifier,
            authorizer=deps.authorizer,
            schedule_background=deps.schedule_background,
        ),
    )
