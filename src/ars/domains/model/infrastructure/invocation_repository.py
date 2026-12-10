"""调用记录仓储：只保存请求 hash、实际路由、用量、时延与 finish reason，不保存正文。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.model.domain.errors import InvocationStateError
from ars.domains.model.domain.models import InvocationStatus, ModelInvocation
from ars.domains.model.domain.scope import CallerScope

from ._rows import invocation_from_row, invocation_parameters
from ._session import ensure_scope, row_count, scope_parameters

INVOCATION_FIELDS = (
    "tenant_id",
    "caller_id",
    "invocation_id",
    "operation",
    "request_hash",
    "alias",
    "status",
    "route_revision",
    "endpoint_id",
    "provider_model_id",
    "provider_request_id",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "finish_reason",
    "latency_ms",
    "error_code",
    "created_at",
    "completed_at",
)

INSERT_INVOCATION = f"""
INSERT INTO model.model_invocations ({", ".join(INVOCATION_FIELDS)})
VALUES ({", ".join(":" + name for name in INVOCATION_FIELDS)})
"""
INVOCATION_BY_ID = f"""
SELECT {", ".join(INVOCATION_FIELDS)} FROM model.model_invocations
WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND invocation_id = :invocation_id
"""
COMPLETE_INVOCATION = """
UPDATE model.model_invocations SET
    status = :status, route_revision = :route_revision, endpoint_id = :endpoint_id,
    provider_model_id = :provider_model_id, provider_request_id = :provider_request_id,
    prompt_tokens = :prompt_tokens, completion_tokens = :completion_tokens,
    total_tokens = :total_tokens, finish_reason = :finish_reason, latency_ms = :latency_ms,
    error_code = :error_code, completed_at = :completed_at
WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND invocation_id = :invocation_id
  AND status = 'prepared'
"""


class PostgresInvocationRepository:
    def __init__(self, session: AsyncSession, scope: CallerScope) -> None:
        self._session = session
        self._scope = scope

    async def insert(self, invocation: ModelInvocation) -> None:
        if invocation.status is not InvocationStatus.PREPARED:
            raise ValueError("only prepared invocations can be inserted")
        await self._session.execute(
            text(INSERT_INVOCATION),
            scope_parameters(self._scope) | invocation_parameters(invocation),
        )

    async def get(self, scope: CallerScope, invocation_id: UUID) -> ModelInvocation | None:
        ensure_scope(self._scope, scope)
        row = (
            (
                await self._session.execute(
                    text(INVOCATION_BY_ID),
                    scope_parameters(scope) | {"invocation_id": invocation_id},
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else invocation_from_row(row)

    async def complete(self, invocation: ModelInvocation) -> None:
        """CAS prepared→终态：并发完成或记录不可见时命中 0 行，调用方回滚整个事务。"""

        if invocation.status is InvocationStatus.PREPARED:
            raise ValueError("a prepared invocation cannot complete itself")
        result = await self._session.execute(
            text(COMPLETE_INVOCATION),
            scope_parameters(self._scope) | invocation_parameters(invocation),
        )
        if row_count(result) != 1:
            raise InvocationStateError()
