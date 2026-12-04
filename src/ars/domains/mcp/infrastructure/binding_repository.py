"""workspace 绑定配置：刷新前读取，发布锁内复核 source_set_digest。"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.domain.catalog import SourceBinding, SourceType
from ars.domains.mcp.domain.scope import CallerScope

from ._session import caller_transaction, optional_text


class PostgresBindingConfigRepository:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def replace_bindings(self, scope: CallerScope, bindings: Sequence[SourceBinding]) -> None:
        async with caller_transaction(self._factory, scope) as session:
            parameters = _scope(scope)
            await session.execute(
                text(
                    """
                    DELETE FROM mcp.workspace_binding_configs
                    WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                      AND workspace_id = :workspace_id
                    """
                ),
                parameters,
            )
            for binding in bindings:
                await session.execute(
                    text(
                        """
                        INSERT INTO mcp.workspace_binding_configs (
                            tenant_id, caller_id, workspace_id, binding_id, binding_revision,
                            source_type, facade_contract_revision
                        ) VALUES (
                            :tenant_id, :caller_id, :workspace_id, :binding_id, :binding_revision,
                            :source_type, :facade_contract_revision
                        )
                        """
                    ),
                    parameters
                    | {
                        "binding_id": binding.binding_id,
                        "binding_revision": binding.binding_revision,
                        "source_type": binding.source_type.value,
                        "facade_contract_revision": binding.facade_contract_revision,
                    },
                )

    async def current_bindings(self, scope: CallerScope) -> tuple[SourceBinding, ...]:
        async with caller_transaction(self._factory, scope) as session:
            rows = (
                await session.execute(
                    text(
                        """
                        SELECT binding_id, binding_revision, source_type, facade_contract_revision
                        FROM mcp.workspace_binding_configs
                        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                          AND workspace_id = :workspace_id
                        ORDER BY binding_id
                        """
                    ),
                    _scope(scope),
                )
            ).mappings()
            return tuple(
                SourceBinding(
                    binding_id=row["binding_id"],
                    binding_revision=row["binding_revision"],
                    source_type=SourceType(row["source_type"]),
                    facade_contract_revision=optional_text(row, "facade_contract_revision"),
                )
                for row in rows
            )


def _scope(scope: CallerScope) -> dict[str, object]:
    return {
        "tenant_id": scope.tenant_id,
        "caller_id": scope.caller_id,
        "workspace_id": scope.workspace_id,
    }
