"""幂等响应存储：键空间含 principal，与业务写入同事务，回滚即无记录。

in_progress 行以 expires_at 为租约，completed 行以 expires_at 为保留期终点；
过期行在 get 时删除并视为不存在。持久化的响应头只保留可重放白名单。
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime
from typing import cast

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.model.domain.models import IdempotencyState, StoredResponse
from ars.domains.model.domain.scope import CallerScope

from ._rows import stored_response_from_row
from ._session import ensure_scope, row_count, scope_parameters

RESPONSE_HEADER_ALLOWLIST = frozenset({"content-type", "x-should-retry", "retry-after"})

_KEY = """
tenant_id = :tenant_id AND caller_id = :caller_id AND operation = :operation
  AND idempotency_key = :idempotency_key AND principal_digest = :principal_digest
"""

DELETE_EXPIRED = f"""
DELETE FROM model.model_idempotency
WHERE {_KEY} AND expires_at <= :now
"""

IDEMPOTENCY_BY_KEY = f"""
SELECT operation, idempotency_key, request_hash, principal_digest, state, http_status,
       response_headers, response_body, response_digest, expires_at
FROM model.model_idempotency
WHERE {_KEY}
"""

INSERT_IDEMPOTENCY = """
INSERT INTO model.model_idempotency (
    tenant_id, caller_id, operation, principal_digest, idempotency_key, request_hash,
    state, http_status, response_headers, response_body, response_digest, expires_at, created_at
) VALUES (
    :tenant_id, :caller_id, :operation, :principal_digest, :idempotency_key, :request_hash,
    :state, :http_status, CAST(:response_headers AS jsonb), :response_body, :response_digest,
    :expires_at, :now
)
"""

COMPLETE_IDEMPOTENCY = f"""
UPDATE model.model_idempotency SET
    state = 'completed', http_status = :http_status,
    response_headers = CAST(:response_headers AS jsonb), response_body = :response_body,
    response_digest = :response_digest, expires_at = :expires_at, completed_at = :now
WHERE {_KEY} AND state = 'in_progress' AND request_hash = :request_hash
"""

LOCK_IDEMPOTENCY = """
SELECT pg_advisory_xact_lock(hashtext('model-idempotency'), hashtext(:material))
"""


class IdempotencyStateError(RuntimeError):
    """completed 记录找不到对应的 in_progress 行：事务必须整体回滚。"""


def replayable_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """只保留可原样重放的白名单头；其余头（date、content-length 等）不持久化。"""

    return {name: value for name, value in headers.items() if name in RESPONSE_HEADER_ALLOWLIST}


class PostgresIdempotencyStore:
    def __init__(self, session: AsyncSession, scope: CallerScope) -> None:
        self._session = session
        self._scope = scope

    async def lock(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> None:
        """串行化同键的 check-then-act；事务级 advisory lock，同一会话可重入。"""

        ensure_scope(self._scope, scope)
        material = canonical_bytes(
            _identity(scope, operation, idempotency_key, principal_digest)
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
        ensure_scope(self._scope, scope)
        parameters = _identity(scope, operation, idempotency_key, principal_digest)
        now = await self._now()
        await self._session.execute(text(DELETE_EXPIRED), parameters | {"now": now})
        row = (
            (await self._session.execute(text(IDEMPOTENCY_BY_KEY), parameters))
            .mappings()
            .one_or_none()
        )
        return None if row is None else stored_response_from_row(row)

    async def put(self, scope: CallerScope, record: StoredResponse) -> None:
        ensure_scope(self._scope, scope)
        parameters = _identity(
            scope, record.operation, record.idempotency_key, record.principal_digest
        )
        now = await self._now()
        if record.state is IdempotencyState.IN_PROGRESS:
            await self._session.execute(
                text(INSERT_IDEMPOTENCY),
                parameters
                | {
                    "request_hash": record.request_hash,
                    "state": record.state.value,
                    "http_status": None,
                    "response_headers": None,
                    "response_body": None,
                    "response_digest": None,
                    "expires_at": record.expires_at,
                    "now": now,
                },
            )
            return
        result = await self._session.execute(
            text(COMPLETE_IDEMPOTENCY),
            parameters
            | {
                "request_hash": record.request_hash,
                "http_status": record.http_status,
                "response_headers": json.dumps(replayable_headers(record.response_headers)),
                "response_body": record.response_body,
                "response_digest": record.response_digest,
                "expires_at": record.expires_at,
                "now": now,
            },
        )
        if row_count(result) != 1:
            raise IdempotencyStateError(
                "completed idempotency record has no in-progress row to complete"
            )

    async def _now(self) -> datetime:
        now = await self._session.scalar(text("SELECT clock_timestamp()"))
        return cast(datetime, now)


def _identity(
    scope: CallerScope, operation: str, idempotency_key: str, principal_digest: str
) -> dict[str, object]:
    return scope_parameters(scope) | {
        "operation": operation,
        "idempotency_key": idempotency_key,
        "principal_digest": principal_digest,
    }
