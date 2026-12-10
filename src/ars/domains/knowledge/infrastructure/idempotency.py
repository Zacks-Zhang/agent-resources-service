"""幂等响应存储：键空间含 principal，与业务写入同事务；删除文档时按 document_ids 重叠清除。"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.knowledge.domain.idempotency import StoredResponse
from ars.domains.knowledge.domain.scope import CallerScope

from ._rows import stored_response_from_row
from ._session import row_count, scope_parameters
from ._sql_runtime import (
    DELETE_IDEMPOTENCY_FOR_DOCUMENTS,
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

        material = canonical_bytes(
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "operation": operation,
                "idempotency_key": idempotency_key,
                "principal_digest": principal_digest,
            }
        ).decode()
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
        await self.put_with_documents(scope, record, document_ids=())

    async def put_with_documents(
        self, scope: CallerScope, record: StoredResponse, *, document_ids: tuple[UUID, ...]
    ) -> None:
        """写入响应副本并登记其涉及的文档，供删除文档时按重叠清除。"""

        await self._session.execute(
            text(INSERT_IDEMPOTENCY),
            scope_parameters(scope)
            | {
                "operation": record.operation,
                "principal_digest": record.principal_digest,
                "idempotency_key": record.idempotency_key,
                "request_hash": record.request_hash,
                "response_status": record.status_code,
                "response_body": canonical_bytes(record.body).decode(),
                "document_ids": list(document_ids),
            },
        )

    async def delete_for_documents(self, scope: CallerScope, document_ids: tuple[UUID, ...]) -> int:
        result = await self._session.execute(
            text(DELETE_IDEMPOTENCY_FOR_DOCUMENTS),
            scope_parameters(scope) | {"document_ids": list(document_ids)},
        )
        return row_count(result)
