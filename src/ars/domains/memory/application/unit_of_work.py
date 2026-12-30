"""记忆域工作单元协议与同事务幂等执行。"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from ars.domains.memory.domain.errors import (
    IdempotencyConflict,
    IdempotencyKeyRequired,
    InvalidRequest,
    MemoryError,
    RevisionConflict,
)
from ars.domains.memory.domain.models import StoredResponse
from ars.domains.memory.domain.ports import (
    EpisodeRepository,
    EventOutbox,
    ExportRepository,
    IdempotencyStore,
    ItemRepository,
    RevisionRepository,
    SearchRepository,
    SpaceRepository,
    TaskAuthorizationRepository,
    TaskRepository,
)
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.tasks import MemoryTask
from ars.kernel.events.models import digest

IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")
_CLIENT_ERROR_STATUS = 400


@runtime_checkable
class MemorySession(Protocol):
    """同一事务内绑定的仓储束；仓储绝不自行提交或回滚。"""

    @property
    def spaces(self) -> SpaceRepository: ...

    @property
    def episodes(self) -> EpisodeRepository: ...

    @property
    def items(self) -> ItemRepository: ...

    @property
    def revisions(self) -> RevisionRepository: ...

    @property
    def search(self) -> SearchRepository: ...

    @property
    def tasks(self) -> TaskRepository: ...

    @property
    def task_authorizations(self) -> TaskAuthorizationRepository: ...

    @property
    def exports(self) -> ExportRepository: ...

    @property
    def events(self) -> EventOutbox: ...

    @property
    def idempotency(self) -> IdempotencyStore: ...


@runtime_checkable
class MemoryUnitOfWork(Protocol):
    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[MemorySession]: ...


@dataclass(frozen=True, slots=True)
class CommandResult:
    """命令结果：HTTP 语义状态码、线上视图与是否为幂等重放。"""

    status_code: int
    body: Mapping[str, object]
    replayed: bool


@dataclass(frozen=True, slots=True)
class AcceptedTask:
    """已被接受的异步任务：幂等结果与任务实体，便于路由生成 Location。"""

    result: CommandResult
    task: MemoryTask


@dataclass(frozen=True, slots=True)
class IdempotentCommand:
    """幂等命令的身份：操作名、客户端键、请求字段、主体摘要与所属空间。

    键空间为 (caller, principal_digest, operation, key)：同 caller 不同 actor 同键互不重放。
    """

    operation: str
    idempotency_key: str | None
    request: Mapping[str, object]
    principal_digest: str
    space_id: str


@dataclass(frozen=True, slots=True)
class IdempotencySlot:
    """事务内已确认“无重放”的幂等占位；命令成功后在同一事务写入响应。"""

    tx: MemorySession
    scope: CallerScope
    command: IdempotentCommand
    idempotency_key: str
    request_hash: str

    async def commit(self, result: CommandResult) -> CommandResult:
        await self.tx.idempotency.put(
            self.scope,
            StoredResponse(
                operation=self.command.operation,
                idempotency_key=self.idempotency_key,
                request_hash=self.request_hash,
                status_code=result.status_code,
                body=result.body,
                principal_digest=self.command.principal_digest,
                space_id=self.command.space_id,
            ),
        )
        return CommandResult(status_code=result.status_code, body=result.body, replayed=False)


def ensure_idempotency_key(idempotency_key: str | None) -> str:
    if idempotency_key is None:
        raise IdempotencyKeyRequired()
    if IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
        raise InvalidRequest("Idempotency-Key must match [A-Za-z0-9._:-]{1,255}")
    return idempotency_key


async def open_idempotency(
    tx: MemorySession, scope: CallerScope, command: IdempotentCommand
) -> CommandResult | IdempotencySlot:
    """查幂等记录：同键同请求返回原响应，同键不同请求抛 IdempotencyConflict。

    先对键空间 (caller, principal_digest, operation, key) 加事务级锁再读取，使并发同键请求
    串行化；返回 IdempotencySlot 表示需要执行命令并在成功后 commit。需要“先提交状态再抛错”
    的用例（competing revision）使用该两阶段形式，普通命令直接用 execute_idempotent。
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
    tx: MemorySession,
    scope: CallerScope,
    command: IdempotentCommand,
    action: Callable[[], Awaitable[CommandResult]],
) -> CommandResult:
    """幂等记录、业务写入与 outbox 在同一事务提交；回滚即无记录。"""

    opened = await open_idempotency(tx, scope, command)
    if isinstance(opened, CommandResult):
        return opened
    return await opened.commit(await action())


def stored_error(result: CommandResult) -> MemoryError | None:
    """已提交的 >=400 响应（目前只有 revision_conflict）在事务提交后还原为领域错误抛出。"""

    if result.status_code < _CLIENT_ERROR_STATUS:
        return None
    code = str(result.body.get("code", ""))
    if code == RevisionConflict.code:
        extensions = result.body.get("extensions", {})
        details = (
            extensions.get("com.omniagent.ars/memory", {}) if isinstance(extensions, dict) else {}
        )
        return RevisionConflict(details=details if isinstance(details, dict) else {})
    return MemoryError("a stored command response cannot be replayed")
