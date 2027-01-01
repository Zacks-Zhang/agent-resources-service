"""memory 生产组合：用 identity 连接池验证 actor，并注入真实任务授权器。"""

# fmt: off
from __future__ import annotations

from dataclasses import dataclass

from ars.composition.database import DatabasePools
from ars.domains.mcp.api.auth import CallerScopeAuthenticator
from ars.domains.memory.api.auth import AUDIENCE, KernelActorVerifier
from ars.domains.memory.api.services import MemoryServiceDependencies, build_services
from ars.domains.memory.application.services import MemoryServices
from ars.domains.memory.application.task_authorization import KernelTaskAuthorizer
from ars.domains.memory.domain.ports import Clock
from ars.domains.memory.infrastructure import InMemorySearchCache
from ars.domains.memory.providers.external import NoExternalMemoryProvider
from ars.kernel.identity.gate_ports import IdentityFencePort
from ars.settings import AppSettings

__all__ = ["MemoryWiring", "build_memory_services"]


@dataclass(frozen=True, slots=True)
class MemoryWiring:
    """记忆域装配结果：MemoryServices 与 memory 端点所需的 caller-scope 认证器。"""

    services: MemoryServices
    caller_scope_authenticator: CallerScopeAuthenticator


def build_memory_services(settings: AppSettings, pools: DatabasePools,
                          identity_fence: IdentityFencePort, clock: Clock) -> MemoryWiring:
    """构造生产记忆服务：identity 事实源、fence 授权器与进程内后台任务调度。"""
    services = build_services(MemoryServiceDependencies(
        factory=pools.memory.factory, clock=clock, cache=InMemorySearchCache(max_entries=1024),
        external=NoExternalMemoryProvider(), schedule_background=True,
        actor_verifier=KernelActorVerifier.from_factory(
            pools.identity.factory, audience=AUDIENCE),
        authorizer=KernelTaskAuthorizer(identity_fence)))
    authenticator = CallerScopeAuthenticator(key=settings.caller_scope_hmac_key, clock=clock.now)
    return MemoryWiring(services=services, caller_scope_authenticator=authenticator)
# fmt: on
