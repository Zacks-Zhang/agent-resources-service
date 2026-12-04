"""workspace 视图配置 revision：暴露与别名配置。"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.domain.scope import CallerScope

from ._session import caller_transaction, int_value


class PostgresViewConfigRepository:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def current_config(self, scope: CallerScope) -> ViewConfig:
        async with caller_transaction(self._factory, scope) as session:
            row = (
                (
                    await session.execute(
                        text(
                            """
                        SELECT exposure_config_revision, alias_config_revision
                        FROM mcp.workspace_view_configs
                        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                          AND workspace_id = :workspace_id
                        """
                        ),
                        _scope(scope),
                    )
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                return ViewConfig(exposure_config_revision=0, alias_config_revision=0)
            return ViewConfig(
                exposure_config_revision=int_value(row, "exposure_config_revision"),
                alias_config_revision=int_value(row, "alias_config_revision"),
            )

    async def replace_config(self, scope: CallerScope, config: ViewConfig) -> None:
        """管理/测试写入；配置变化会使旧候选的 source_set_digest 失效。"""

        async with caller_transaction(self._factory, scope) as session:
            await session.execute(
                text(
                    """
                    INSERT INTO mcp.workspace_view_configs (
                        tenant_id, caller_id, workspace_id,
                        exposure_config_revision, alias_config_revision
                    ) VALUES (
                        :tenant_id, :caller_id, :workspace_id,
                        :exposure_config_revision, :alias_config_revision
                    )
                    ON CONFLICT (tenant_id, caller_id, workspace_id) DO UPDATE SET
                        exposure_config_revision = EXCLUDED.exposure_config_revision,
                        alias_config_revision = EXCLUDED.alias_config_revision
                    """
                ),
                _scope(scope)
                | {
                    "exposure_config_revision": config.exposure_config_revision,
                    "alias_config_revision": config.alias_config_revision,
                },
            )


def _scope(scope: CallerScope) -> dict[str, object]:
    return {
        "tenant_id": scope.tenant_id,
        "caller_id": scope.caller_id,
        "workspace_id": scope.workspace_id,
    }
