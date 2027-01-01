"""MCP 控制面生产组合：真实 Postgres 仓储、JWS 签名器与 refresh 依赖 fail-closed 适配。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ars.composition.database import DatabasePools
from ars.domains.mcp.api.auth import CallerScopeAuthenticator
from ars.domains.mcp.api.container import ControlPlaneDependencies, McpControlPlaneServices
from ars.domains.mcp.api.services import build_services
from ars.domains.mcp.application.ports import ControlFactsPort, PrivateKeyProvider
from ars.domains.mcp.domain.catalog import DiscoveredCapability, SourceBinding
from ars.domains.mcp.domain.errors import RefreshDependencyUnavailable
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.ports import Clock, DiscoveryPort
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import JwsSnapshotSigner
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresCapabilityViewRepository,
    PostgresRefreshTaskRepository,
    PostgresSigningKeyRepository,
    PostgresViewConfigRepository,
)
from ars.settings import AppSettings

__all__ = ["McpPortOverrides", "McpWiring", "build_mcp_services"]


@dataclass(frozen=True, slots=True)
class McpPortOverrides:
    """refresh 外部依赖注入缝；生产默认不提供任何实现，保持 fail-closed。"""

    discovery: DiscoveryPort | None = None
    facts: ControlFactsPort | None = None
    private_keys: PrivateKeyProvider | None = None


@dataclass(frozen=True, slots=True)
class McpWiring:
    """MCP 控制面装配结果：应用服务与端点所需的 caller-scope 认证器。"""

    services: McpControlPlaneServices
    caller_scope_authenticator: CallerScopeAuthenticator


class UnavailableDiscovery:
    """refresh 发现端口的生产默认实现：显式失败，不伪造发现结果。"""

    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]:
        raise RefreshDependencyUnavailable()


class UnavailableControlFacts:
    """refresh 控制事实端口的生产默认实现：显式失败，不伪造控制事实。"""

    async def current_facts(
        self, scope: CallerScope, snapshot_revision: int, mapping_ids: Sequence[str]
    ) -> Mapping[str, MappingControlFacts]:
        raise RefreshDependencyUnavailable()


class UnavailablePrivateKeyProvider:
    """签名私钥提供者的生产默认实现：显式失败，不内置任何私钥。"""

    async def private_jwk(self, key_id: str, key_revision: int) -> Mapping[str, object] | None:
        raise RefreshDependencyUnavailable()


def build_mcp_services(
    settings: AppSettings,
    pools: DatabasePools,
    clock: Clock,
    overrides: McpPortOverrides | None = None,
) -> McpWiring:
    """构造生产 MCP 控制面服务：真实 Postgres 仓储 + JwsSnapshotSigner + fail-closed 默认端口。"""
    resolved = overrides if overrides is not None else McpPortOverrides()
    factory = pools.mcp.factory
    services = build_services(
        ControlPlaneDependencies(
            views=PostgresCapabilityViewRepository(factory),
            keys=PostgresSigningKeyRepository(factory),
            tasks=PostgresRefreshTaskRepository(factory),
            bindings=PostgresBindingConfigRepository(factory),
            config=PostgresViewConfigRepository(factory),
            discovery=(
                resolved.discovery if resolved.discovery is not None else UnavailableDiscovery()
            ),
            facts=(resolved.facts if resolved.facts is not None else UnavailableControlFacts()),
            signer=JwsSnapshotSigner(),
            private_keys=(
                resolved.private_keys
                if resolved.private_keys is not None
                else UnavailablePrivateKeyProvider()
            ),
            clock=clock,
        )
    )
    authenticator = CallerScopeAuthenticator(key=settings.caller_scope_hmac_key, clock=clock.now)
    return McpWiring(services=services, caller_scope_authenticator=authenticator)
