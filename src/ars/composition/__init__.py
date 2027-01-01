"""组合根：按域连接池、启动期 expand 迁移、readiness 与 memory/identity/mcp 生产接线。"""

from ars.composition.clock import SystemClock
from ars.composition.database import DatabasePools, DomainPool, create_pools
from ars.composition.identity import PostgresIdentityFence, identity_transaction
from ars.composition.mcp import McpPortOverrides, build_mcp_services
from ars.composition.memory import MemoryWiring, build_memory_services
from ars.composition.migrations import MigrationBootstrapError, run_expand_migrations
from ars.composition.readiness import ReadinessChecker, ReadinessReport
from ars.composition.runtime import AppRuntime, StartupError, startup

__all__ = [
    "AppRuntime",
    "DatabasePools",
    "DomainPool",
    "McpPortOverrides",
    "MemoryWiring",
    "MigrationBootstrapError",
    "PostgresIdentityFence",
    "ReadinessChecker",
    "ReadinessReport",
    "StartupError",
    "SystemClock",
    "build_mcp_services",
    "build_memory_services",
    "create_pools",
    "identity_transaction",
    "run_expand_migrations",
    "startup",
]
