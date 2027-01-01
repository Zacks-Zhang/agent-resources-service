"""MCP 控制面组合根单元测试：默认 fail-closed 适配器、端口覆盖与装配。"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.composition import McpPortOverrides, SystemClock, build_mcp_services
from ars.composition.database import DatabasePools, DomainPool
from ars.composition.mcp import (
    McpWiring,
    UnavailableControlFacts,
    UnavailableDiscovery,
    UnavailablePrivateKeyProvider,
)
from ars.domains.mcp.api.auth import CALLER_SCOPE, CallerScopeAuthenticator, encode_scope_token
from ars.domains.mcp.api.container import McpControlPlaneServices
from ars.domains.mcp.api.services import ApplicationControlPlaneServices
from ars.domains.mcp.application.publish import CapabilityViewPublisher
from ars.domains.mcp.domain.catalog import DiscoveredCapability, SourceBinding
from ars.domains.mcp.domain.errors import McpControlPlaneError, RefreshDependencyUnavailable
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import JwsSnapshotSigner
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresCapabilityViewRepository,
    PostgresRefreshTaskRepository,
    PostgresSigningKeyRepository,
    PostgresViewConfigRepository,
)
from ars.settings import AppSettings, DatabaseSettings

_SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-a", workspace_id="ws-1")
_RUNTIME_URL = "postgresql+asyncpg://mcp_app:local-only-password@127.0.0.1:1/ars_persistence"
_MIGRATION_URL = "postgresql://mcp_migrator:local-only-password@127.0.0.1:1/ars_persistence"
_KEY = b"appwire-s5-unit-hmac-key-0123456789"
_EXPECTED_HTTP_STATUS = 503


class _Ports:
    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]:
        return ()

    async def current_facts(
        self, scope: CallerScope, snapshot_revision: int, mapping_ids: Sequence[str]
    ) -> Mapping[str, MappingControlFacts]:
        return {}

    async def private_jwk(self, key_id: str, key_revision: int) -> Mapping[str, object] | None:
        return None


def _settings() -> AppSettings:
    return AppSettings(
        caller_scope_hmac_key=_KEY,
        identity_database_url=_RUNTIME_URL,
        memory_database_url=_RUNTIME_URL,
        mcp_database_url=_RUNTIME_URL,
        identity_migration_database_url=_MIGRATION_URL,
        memory_migration_database_url=_MIGRATION_URL,
        mcp_migration_database_url=_MIGRATION_URL,
        database=DatabaseSettings(1, 0, 1.0, 60),
        migrations_root=Path("migrations"),
        psql_bin="psql",
        readiness_timeout_seconds=1.0,
    )


def _pools() -> DatabasePools:
    engine = create_async_engine(_RUNTIME_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    pool = DomainPool(domain="mcp", engine=engine, factory=factory)
    return DatabasePools(identity=pool, memory=pool, mcp=pool)


def test_unavailable_adapters_fail_closed_with_stable_error() -> None:
    calls = (
        UnavailableDiscovery().discover(_SCOPE, ()),
        UnavailableControlFacts().current_facts(_SCOPE, 1, ()),
        UnavailablePrivateKeyProvider().private_jwk("key-1", 1),
    )
    for call in calls:
        with pytest.raises(RefreshDependencyUnavailable) as caught:
            asyncio.run(call)
        error = caught.value
        assert error.code == "refresh_dependency_unavailable"
        assert error.status_code == _EXPECTED_HTTP_STATUS
        assert isinstance(error, McpControlPlaneError)
        assert "discovery" in error.detail and "control facts" in error.detail
        assert "signing key" in error.detail


def test_build_mcp_services_wires_defaults_fail_closed_and_port_overrides() -> None:
    settings, clock, pools = _settings(), SystemClock(), _pools()
    ports = _Ports()
    defaults = McpPortOverrides()
    partial = McpPortOverrides(discovery=ports)
    full = McpPortOverrides(discovery=ports, facts=ports, private_keys=ports)
    assert defaults.discovery is None and defaults.facts is None and defaults.private_keys is None
    assert partial.facts is None and partial.private_keys is None
    assert not hasattr(defaults, "__dict__")
    with pytest.raises(FrozenInstanceError):
        defaults.__setattr__("discovery", ports)
    try:
        default_wiring = build_mcp_services(settings, pools, clock)
        empty_wiring = build_mcp_services(settings, pools, clock, overrides=McpPortOverrides())
        partial_wiring = build_mcp_services(settings, pools, clock, overrides=partial)
        full_wiring = build_mcp_services(settings, pools, clock, overrides=full)
    finally:
        asyncio.run(pools.aclose())

    assert isinstance(default_wiring, McpWiring)
    services = default_wiring.services
    assert isinstance(services, ApplicationControlPlaneServices)
    assert isinstance(services, McpControlPlaneServices)
    assert isinstance(services.views, PostgresCapabilityViewRepository)
    assert isinstance(services.keys, PostgresSigningKeyRepository)
    assert isinstance(services.tasks, PostgresRefreshTaskRepository)
    assert isinstance(services.bindings, PostgresBindingConfigRepository)
    assert isinstance(services.config, PostgresViewConfigRepository)
    assert isinstance(services.signer, JwsSnapshotSigner)
    assert services.clock is clock
    assert isinstance(services.discovery, UnavailableDiscovery)
    authenticator = default_wiring.caller_scope_authenticator
    assert isinstance(authenticator, CallerScopeAuthenticator)
    assert authenticator.key == settings.caller_scope_hmac_key
    token = encode_scope_token(
        tenant_id="tenant-1",
        caller_id="caller-a",
        scopes=(CALLER_SCOPE,),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        key=settings.caller_scope_hmac_key,
    )
    assert authenticator.authenticate(token).caller_id == "caller-a"
    with pytest.raises(RefreshDependencyUnavailable):
        asyncio.run(services.discovery.discover(_SCOPE, ()))

    partial_services = cast(ApplicationControlPlaneServices, partial_wiring.services)
    full_services = cast(ApplicationControlPlaneServices, full_wiring.services)
    empty_services = cast(ApplicationControlPlaneServices, empty_wiring.services)
    for wiring_services in (partial_services, full_services, empty_services):
        assert isinstance(wiring_services, ApplicationControlPlaneServices)
    assert partial_services.discovery is ports
    partial_publisher = cast(CapabilityViewPublisher, partial_services.publisher)
    assert isinstance(partial_publisher._facts, UnavailableControlFacts)
    assert full_services.discovery is ports
    publisher = cast(CapabilityViewPublisher, full_services.publisher)
    assert publisher._facts is ports
    assert publisher._builder._signing.private_keys is ports
    assert isinstance(empty_services.discovery, UnavailableDiscovery)
