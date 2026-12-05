"""知识库域工作单元协议与同事务幂等执行。"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

from ars.domains.knowledge.domain.errors import (
    IdempotencyConflict,
    IdempotencyKeyRequired,
    InvalidRequest,
)
from ars.domains.knowledge.domain.idempotency import StoredResponse
from ars.domains.knowledge.domain.ports import (
    ChunkRepository,
    DocumentRepository,
    EventOutbox,
    IdempotencyStore,
    IndexRevisionRepository,
    KnowledgeBaseRepository,
    RetrievalRecordRepository,
    SearchRepository,
    TaskRepository,
    UploadSessionRepository,
)
from ars.domains.knowledge.domain.scope import CallerScope
from ars.kernel.events.models import digest

__all__ = [
    "AcceptedTask",
    "CommandResult",
    "IdempotentCommand",
    "IdempotencySlot",
    "KnowledgeIdempotencyStore",
    "KnowledgeSession",
    "KnowledgeUnitOfWork",
    "ensure_idempotency_key",
    "execute_idempotent",
    "open_idempotency",
]

IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")


@runtime_checkable
class KnowledgeIdempotencyStore(IdempotencyStore, Protocol):
    """幂等存储除 domain 端口外，还必须登记响应涉及的文档，供删除文档时清理副本。"""

    async def put_with_documents(
        self, scope: CallerScope, record: StoredResponse, *, document_ids: tuple[UUID, ...]
    ) -> None: ...


@runtime_checkable
class KnowledgeSession(Protocol):
    """同一事务内绑定的仓储束；仓储绝不自行提交或回滚。"""

    @property
    def bases(self) -> KnowledgeBaseRepository: ...

    @property
    def index_revisions(self) -> IndexRevisionRepository: ...

    @property
    def documents(self) -> DocumentRepository: ...

    @property
    def chunks(self) -> ChunkRepository: ...

    @property
    def search(self) -> SearchRepository: ...

    @property
    def records(self) -> RetrievalRecordRepository: ...

    @property
    def uploads(self) -> UploadSessionRepository: ...

    @property
    def tasks(self) -> TaskRepository: ...

    @property
    def events(self) -> EventOutbox: ...

    @property
    def idempotency(self) -> KnowledgeIdempotencyStore: ...


@runtime_checkable
class KnowledgeUnitOfWork(Protocol):
    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[KnowledgeSession]: ...


@dataclass(frozen=True, slots=True)
class CommandResult:
    """命令结果：HTTP 语义状态码、线上视图与是否为幂等重放。"""

    status_code: int
    body: Mapping[str, object]
    replayed: bool


@dataclass(frozen=True, slots=True)
class AcceptedTask:
    """已被接受的后台任务：幂等结果与任务实体，便于路由生成 Location。"""

    result: CommandResult
    task_id: UUID


@dataclass(frozen=True, slots=True)
class IdempotentCommand:
    """幂等命令身份：键空间为 (caller, principal_digest, operation, key)。"""

    operation: str
    idempotency_key: str | None
    request: Mapping[str, object]
    principal_digest: str


@dataclass(frozen=True, slots=True)
class IdempotencySlot:
    """事务内已确认“无重放”的幂等占位；命令成功后在同一事务写入响应。"""

    tx: KnowledgeSession
    scope: CallerScope
    command: IdempotentCommand
    idempotency_key: str
    request_hash: str

    async def commit(
        self, result: CommandResult, *, document_ids: tuple[UUID, ...] = ()
    ) -> CommandResult:
        await self.tx.idempotency.put_with_documents(
            self.scope,
            StoredResponse(
                operation=self.command.operation,
                idempotency_key=self.idempotency_key,
                request_hash=self.request_hash,
                status_code=result.status_code,
                body=result.body,
                principal_digest=self.command.principal_digest,
            ),
            document_ids=document_ids,
        )
        return CommandResult(status_code=result.status_code, body=result.body, replayed=False)


def ensure_idempotency_key(idempotency_key: str | None) -> str:
    if idempotency_key is None:
        raise IdempotencyKeyRequired()
    if IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
        raise InvalidRequest("Idempotency-Key must match [A-Za-z0-9._:-]{1,255}")
    return idempotency_key


async def peek_idempotency(
    tx: KnowledgeSession, scope: CallerScope, command: IdempotentCommand
) -> CommandResult | None:
    """无锁预检幂等记录：让已完成命令的重放不必再次触碰对象存储等外部资源。

    预检只是优化，不是正确性来源：执行路径仍必须经 open_idempotency 的加锁读取。
    """

    key = ensure_idempotency_key(command.idempotency_key)
    request_hash = digest({"operation": command.operation, "request": command.request})
    stored = await tx.idempotency.get(
        scope,
        operation=command.operation,
        idempotency_key=key,
        principal_digest=command.principal_digest,
    )
    if stored is None:
        return None
    if stored.request_hash != request_hash:
        raise IdempotencyConflict()
    return CommandResult(status_code=stored.status_code, body=stored.body, replayed=True)


async def open_idempotency(
    tx: KnowledgeSession, scope: CallerScope, command: IdempotentCommand
) -> CommandResult | IdempotencySlot:
    """查幂等记录：同键同请求返回原响应，同键不同请求抛 IdempotencyConflict。

    先对键空间加事务级锁再读取，使并发同键请求串行化；返回 IdempotencySlot 表示需要执行
    命令并在成功后 commit。幂等记录、业务写入与 outbox 在同一事务提交，回滚即无记录。
    """

    key = ensure_idempotency_key(command.idempotency_key)
    request_hash = digest({"operation": command.operation, "request": command.request})
    await tx.idempotency.lock(
        scope,
        operation=command.operation,
        idempotency_key=key,
        principal_digest=command.principal_digest,
    )
    stored = await tx.idempotency.get(
        scope,
        operation=command.operation,
        idempotency_key=key,
        principal_digest=command.principal_digest,
    )
    if stored is not None:
        if stored.request_hash != request_hash:
            raise IdempotencyConflict()
        return CommandResult(status_code=stored.status_code, body=stored.body, replayed=True)
    return IdempotencySlot(
        tx=tx,
        scope=scope,
        command=command,
        idempotency_key=key,
        request_hash=request_hash,
    )


async def execute_idempotent(
    tx: KnowledgeSession,
    scope: CallerScope,
    command: IdempotentCommand,
    action: Callable[[], Awaitable[CommandResult]],
) -> CommandResult:
    """幂等记录、业务写入与 outbox 在同一事务提交；回滚即无记录。"""

    opened = await open_idempotency(tx, scope, command)
    if isinstance(opened, CommandResult):
        return opened
    return await opened.commit(await action())
