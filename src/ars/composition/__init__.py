"""组合根：按域运行时连接池与启动期 expand 迁移适配（尚未接入应用工厂）。"""

from ars.composition.database import DatabasePools, DomainPool, create_pools
from ars.composition.migrations import MigrationBootstrapError, run_expand_migrations

__all__ = [
    "DatabasePools",
    "DomainPool",
    "MigrationBootstrapError",
    "create_pools",
    "run_expand_migrations",
]
