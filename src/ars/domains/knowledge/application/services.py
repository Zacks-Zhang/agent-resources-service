"""KnowledgeServices 门面：组装用例服务与 worker，并在接受任务后调度后台执行。"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, runtime_checkable
from uuid import UUID, uuid4

from ars.domains.knowledge.application.document_reads import DocumentQueries
from ars.domains.knowledge.application.documents import DocumentService
from ars.domains.knowledge.application.ingestion import KnowledgeWorker
from ars.domains.knowledge.application.knowledge_bases import KnowledgeBaseService
from ars.domains.knowledge.application.retrieval import RetrievalService
from ars.domains.knowledge.application.tasks import TaskService
from ars.domains.knowledge.application.unit_of_work import KnowledgeUnitOfWork
from ars.domains.knowledge.application.uploads import UploadService
from ars.domains.knowledge.domain.ports import Clock, ObjectStore
from ars.domains.knowledge.domain.scope import CallerScope

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import ActorVerifier

__all__ = [
    "ApplicationKnowledgeServices",
    "KnowledgeServices",
    "ServiceOptions",
]

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ServiceOptions:
    """进程级运行选项：verifier 供认证容器使用；关闭后台调度后由测试手动 run_once。"""

    actor_verifier: ActorVerifier | None = None
    schedule_background: bool = True
    retrieval_timeout_ms: int = 3000
    upload_url_ttl_seconds: int = 600


@runtime_checkable
class KnowledgeServices(Protocol):
    """路由与 provider SPI 只依赖该协议；方法与各用例服务同名同参（principal 为首参）。"""

    bases: KnowledgeBaseService
    documents: DocumentService
    queries: DocumentQueries
    uploads: UploadService
    retrieval: RetrievalService
    tasks: TaskService
    worker: KnowledgeWorker
    actor_verifier: ActorVerifier | None


class ApplicationKnowledgeServices:
    """KnowledgeServices 的应用层实现；后台任务只记录异常类型名，不记录可能含正文的异常文本。"""

    def __init__(
        self,
        *,
        uow: KnowledgeUnitOfWork,
        clock: Clock,
        objects: ObjectStore,
        cursor_key: bytes,
        options: ServiceOptions = ServiceOptions(),
    ) -> None:
        self._schedule_background = options.schedule_background
        self._owner = f"knowledge-worker-{uuid4().hex}"
        self._background: set[asyncio.Task[None]] = set()
        self.bases = KnowledgeBaseService(
            uow=uow, clock=clock, scheduler=self, cursor_key=cursor_key
        )
        self.documents = DocumentService(uow=uow, clock=clock, objects=objects, scheduler=self)
        self.queries = DocumentQueries(uow=uow, clock=clock, objects=objects, cursor_key=cursor_key)
        self.uploads = UploadService(
            uow=uow,
            clock=clock,
            objects=objects,
            url_ttl_seconds=options.upload_url_ttl_seconds,
        )
        self.retrieval = RetrievalService(
            uow=uow, clock=clock, timeout_ms=options.retrieval_timeout_ms
        )
        self.worker = KnowledgeWorker(uow=uow, clock=clock, objects=objects)
        self.tasks = TaskService(uow=uow, clock=clock, scheduler=self)
        self.actor_verifier = options.actor_verifier

    def schedule(self, scope: CallerScope, task_id: UUID) -> None:
        if self._schedule_background:
            task = asyncio.create_task(self._run(scope, task_id))
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    async def _run(self, scope: CallerScope, task_id: UUID) -> None:
        try:
            await self.worker.run_once(scope, task_id, owner=self._owner)
        except Exception as error:
            _LOG.warning("knowledge background task %s failed: %s", task_id, type(error).__name__)
