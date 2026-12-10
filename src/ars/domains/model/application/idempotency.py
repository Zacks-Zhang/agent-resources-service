"""幂等身份与同事务辅助：键校验、request hash、键空间占位与原响应重放。

键空间为 (scope, operation, idempotency_key, principal_digest)；先加事务级锁再读取，
同键并发请求串行化。注册表命令在一个事务内完成占位与写入；同步调用分两个事务，
in_progress 记录以 expires_at 为租约，completed 记录以 expires_at 为保留期终点。
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from ars.domains.model.domain.errors import (
    IdempotencyConflict,
    IdempotencyInProgress,
    IdempotencyKeyRequired,
    InvalidRequest,
)
from ars.domains.model.domain.models import IdempotencyState, StoredResponse, body_digest
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import ModelSession
from ars.kernel.events.models import digest

from .unit_of_work import InvocationResult, RegistryResult

OPENAI_PROFILE = "openai-v1"
OPENAI_PREFIX = "openai:"
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")


def request_hash(operation: str, request: Mapping[str, object]) -> str:
    """原生为 digest({operation, request})；OpenAI 另含 profile 键，保留省略与 null 的差异。"""

    if operation.startswith(OPENAI_PREFIX):
        return digest({"profile": OPENAI_PROFILE, "operation": operation, "request": request})
    return digest({"operation": operation, "request": request})


@dataclass(frozen=True, slots=True, kw_only=True)
class IdempotencyIdentity:
    """一次幂等命令的身份：操作名、客户端键、请求摘要与凭据主体摘要。"""

    operation: str
    idempotency_key: str
    request_hash: str
    principal_digest: str

    @classmethod
    def create(
        cls,
        *,
        operation: str,
        idempotency_key: str,
        request: Mapping[str, object],
        principal_digest: str,
    ) -> IdempotencyIdentity:
        if idempotency_key is None:
            raise IdempotencyKeyRequired()
        if _IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
            raise InvalidRequest("Idempotency-Key must match [A-Za-z0-9._:-]{1,255}")
        return cls(
            operation=operation,
            idempotency_key=idempotency_key,
            request_hash=request_hash(operation, request),
            principal_digest=principal_digest,
        )

    def in_progress(self, *, expires_at: datetime) -> StoredResponse:
        return StoredResponse(
            operation=self.operation,
            idempotency_key=self.idempotency_key,
            request_hash=self.request_hash,
            principal_digest=self.principal_digest,
            state=IdempotencyState.IN_PROGRESS,
            http_status=None,
            response_headers={},
            response_body=b"",
            response_digest=None,
            expires_at=expires_at,
        )

    def completed(
        self,
        *,
        http_status: int,
        headers: Mapping[str, str],
        body: bytes,
        expires_at: datetime,
    ) -> StoredResponse:
        return StoredResponse(
            operation=self.operation,
            idempotency_key=self.idempotency_key,
            request_hash=self.request_hash,
            principal_digest=self.principal_digest,
            state=IdempotencyState.COMPLETED,
            http_status=http_status,
            response_headers=dict(headers),
            response_body=body,
            response_digest=body_digest(body),
            expires_at=expires_at,
        )


async def claim_idempotency(
    tx: ModelSession, scope: CallerScope, identity: IdempotencyIdentity
) -> StoredResponse | None:
    """锁定键空间并读取：无记录返回 None；同键不同请求或在执行中抛错；完成态返回原记录。"""

    key = {
        "operation": identity.operation,
        "idempotency_key": identity.idempotency_key,
        "principal_digest": identity.principal_digest,
    }
    await tx.idempotency.lock(scope, **key)
    stored = await tx.idempotency.get(scope, **key)
    if stored is None:
        return None
    if stored.request_hash != identity.request_hash:
        raise IdempotencyConflict()
    if stored.state is IdempotencyState.IN_PROGRESS:
        raise IdempotencyInProgress()
    return stored


def replay_invocation(stored: StoredResponse) -> InvocationResult:
    return InvocationResult(
        status_code=_status(stored),
        body=stored.response_body,
        headers=dict(stored.response_headers),
        replayed=True,
    )


async def execute_idempotent(
    tx: ModelSession,
    scope: CallerScope,
    identity: IdempotencyIdentity,
    action: Callable[[], Awaitable[RegistryResult]],
    *,
    expires_at: datetime,
) -> RegistryResult:
    """注册表命令：幂等占位、业务写入与 outbox 在同一事务提交；回滚即无记录。

    占位与完成态写入同一事务，占位记录对外不可见，因此其租约直接取保留期终点。
    """

    stored = await claim_idempotency(tx, scope, identity)
    if stored is not None:
        return _replay_registry(stored)
    await tx.idempotency.put(scope, identity.in_progress(expires_at=expires_at))
    result = await action()
    body = json.dumps(dict(result.body), ensure_ascii=False, separators=(",", ":")).encode()
    await tx.idempotency.put(
        scope,
        identity.completed(
            http_status=result.status_code, headers={}, body=body, expires_at=expires_at
        ),
    )
    return result


def _replay_registry(stored: StoredResponse) -> RegistryResult:
    body = cast(dict[str, object], json.loads(stored.response_body))
    return RegistryResult(status_code=_status(stored), body=body, replayed=True)


def _status(stored: StoredResponse) -> int:
    return cast(int, stored.http_status)
