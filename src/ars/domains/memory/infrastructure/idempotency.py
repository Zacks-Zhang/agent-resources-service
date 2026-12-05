"""幂等响应存储：键空间含 principal 与 space，与业务写入同事务，回滚即无记录。"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.domain.models import StoredResponse
from ars.domains.memory.domain.scope import CallerScope

from ._rows import stored_response_from_row
from ._session import row_count, scope_parameters
from ._sql import (
    DELETE_IDEMPOTENCY_SPACE,
    IDEMPOTENCY_BY_KEY,
    INSERT_IDEMPOTENCY,
    LOCK_IDEMPOTENCY,
)


class PostgresIdempotencyStore:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def lock(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> None:
        """串行化同键的 check-then-act；事务级 advisory lock，同一会话可重入。"""

        material = _material(
            scope,
            operation=operation,
            idempotency_key=idempotency_key,
            principal_digest=principal_digest,
        )
        await self._session.execute(text(LOCK_IDEMPOTENCY), {"material": material})

    async def get(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> StoredResponse | None:
        row = (
            (
                await self._session.execute(
                    text(IDEMPOTENCY_BY_KEY),
                    scope_parameters(scope)
                    | {
                        "operation": operation,
                        "idempotency_key": idempotency_key,
                        "principal_digest": principal_digest,
                    },
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else stored_response_from_row(row)

    async def put(self, scope: CallerScope, record: StoredResponse) -> None:
        await self._session.execute(
            text(INSERT_IDEMPOTENCY),
            scope_parameters(scope)
            | {
                "operation": record.operation,
                "principal_digest": record.principal_digest,
                "space_id": record.space_id,
                "idempotency_key": record.idempotency_key,
                "request_hash": record.request_hash,
                "response_status": record.status_code,
                "response_body": canonical_bytes(record.body).decode(),
            },
        )

    async def delete_space(self, scope: CallerScope, space_id: str) -> int:
        """forget 时清除含正文的幂等响应副本；返回删除行数。"""

        result = await self._session.execute(
            text(DELETE_IDEMPOTENCY_SPACE), scope_parameters(scope) | {"space_id": space_id}
        )
        return row_count(result)


def _material(scope: CallerScope, **parts: str) -> str:
    return canonical_bytes(
        {"tenant_id": scope.tenant_id, "caller_id": scope.caller_id, **parts}
    ).decode()
