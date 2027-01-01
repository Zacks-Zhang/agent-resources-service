"""组合根：按域连接池、启动期 expand 迁移、readiness 与应用启动编排。"""

from ars.composition.database import DatabasePools, DomainPool, create_pools
from ars.composition.migrations import MigrationBootstrapError, run_expand_migrations
from ars.composition.readiness import ReadinessChecker, ReadinessReport
from ars.composition.runtime import AppRuntime, StartupError, startup

__all__ = [
    "AppRuntime",
    "DatabasePools",
    "DomainPool",
    "MigrationBootstrapError",
    "ReadinessChecker",
    "ReadinessReport",
    "StartupError",
    "create_pools",
    "run_expand_migrations",
    "startup",
]
