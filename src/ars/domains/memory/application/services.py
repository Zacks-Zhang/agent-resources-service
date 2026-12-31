"""MemoryServices 门面：组装用例服务，并在接受任务后调度后台执行；不含基础设施装配。"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, runtime_checkable
from uuid import UUID, uuid4

from ars.domains.memory.application.consolidation import ConsolidationService
from ars.domains.memory.application.episodes import EpisodeService
from ars.domains.memory.application.items import ItemService
from ars.domains.memory.application.search import SearchService
from ars.domains.memory.application.spaces import MemorySpaceService
from ars.domains.memory.application.task_authorization import TaskAuthorizer
from ars.domains.memory.application.unit_of_work import AcceptedTask, MemoryUnitOfWork
from ars.domains.memory.domain.capabilities import BUILTIN_CAPABILITIES, ProviderCapabilities
from ars.domains.memory.domain.ports import Clock, ExternalCleanupPort, SearchCache
from ars.domains.memory.domain.scope import CallerScope

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import ActorVerifier

__all__ = [
    "AcceptedTask",
    "ApplicationMemoryServices",
    "MemoryServices",
    "ServiceOptions",
]

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ServiceOptions:
    """进程级运行选项：verifier 供认证容器使用；关闭后台调度后由测试手动 run_once。"""

    actor_verifier: ActorVerifier | None = None
    authorizer: TaskAuthorizer | None = None
    schedule_background: bool = True


@runtime_checkable
class MemoryServices(Protocol):
    """路由与 provider SPI 只依赖该协议；方法与各用例服务同名同参（principal 为首参）。"""

    spaces: MemorySpaceService
    episodes: EpisodeService
    items: ItemService
    search: SearchService
    consolidation: ConsolidationService
    capabilities: ProviderCapabilities
    actor_verifier: ActorVerifier | None


class ApplicationMemoryServices:
    """MemoryServices 的应用层实现；后台任务只记录异常类型名，不记录可能含正文的异常文本。"""

    def __init__(
        self,
        *,
        uow: MemoryUnitOfWork,
        clock: Clock,
        cache: SearchCache,
        external: ExternalCleanupPort,
        options: ServiceOptions = ServiceOptions(),
    ) -> None:
        self.spaces = MemorySpaceService(uow=uow, clock=clock)
        self.episodes = EpisodeService(uow=uow, clock=clock)
        self.items = ItemService(uow=uow, clock=clock)
        self.search = SearchService(uow=uow, clock=clock, cache=cache)
        # fmt: off
        self.consolidation = ConsolidationService(
            uow=uow, clock=clock, cache=cache, external=external, scheduler=self,
            authorizer=options.authorizer)
        # fmt: on
        self.capabilities = BUILTIN_CAPABILITIES
        self.actor_verifier = options.actor_verifier
        self._schedule_background = options.schedule_background
        self._owner = f"memory-worker-{uuid4().hex}"
        self._background: set[asyncio.Task[None]] = set()

    def schedule(self, scope: CallerScope, task_id: UUID) -> None:
        if self._schedule_background:
            task = asyncio.create_task(self._run(scope, task_id))
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    async def _run(self, scope: CallerScope, task_id: UUID) -> None:
        try:
            await self.consolidation.run_once(scope, task_id, owner=self._owner)
        except Exception as error:
            _LOG.warning("memory background task %s failed: %s", task_id, type(error).__name__)
