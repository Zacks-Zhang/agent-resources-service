"""文档命令：按文本创建（服务端写对象）、删除（tombstone + 清理任务）、摄入与重新索引。"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from ars.domains.knowledge.application.access import (
    KNOWLEDGE_ADMIN_SCOPE,
    KNOWLEDGE_SCOPE,
    require_scopes,
)
from ars.domains.knowledge.application.kb_commands import (
    active_base_for_update,
    idempotent_command,
)
from ars.domains.knowledge.application.task_views import task_view
from ars.domains.knowledge.application.tasks import (
    CleanupRequest,
    TaskScheduler,
    TaskSpec,
    document_cleanup,
    queued_task,
    task_event,
)
from ars.domains.knowledge.application.unit_of_work import (
    AcceptedTask,
    CommandResult,
    KnowledgeSession,
    KnowledgeUnitOfWork,
    open_idempotency,
)
from ars.domains.knowledge.application.views import document_view
from ars.domains.knowledge.application.worker_support import required_cleanup_task
from ars.domains.knowledge.domain.enums import (
    CleanupStatus,
    DocumentStatus,
    KnowledgeBaseStatus,
    MimeKind,
    ParseStatus,
    SourceKind,
    TaskKind,
)
from ars.domains.knowledge.domain.errors import (
    DocumentNotActive,
    DocumentNotFound,
    InvalidRequest,
    KnowledgeBaseNotActive,
    KnowledgeBaseNotFound,
)
from ars.domains.knowledge.domain.events import document_aggregate, knowledge_event
from ars.domains.knowledge.domain.models import Document, DocumentVersion
from ars.domains.knowledge.domain.ports import Clock, ObjectStore
from ars.domains.knowledge.domain.scope import AclRef, CallerScope
from ars.domains.knowledge.domain.tasks import KnowledgeTask
from ars.domains.knowledge.providers.capabilities import CAPABILITIES, ProviderCapabilities
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = [
    "DocumentIdentity",
    "DocumentService",
    "DocumentTextCreate",
    "knowledge_object_key",
    "sha256_digest",
]

_LOG = logging.getLogger(__name__)


def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def knowledge_object_key(
    scope: CallerScope,
    kb_id: UUID,
    document_id: UUID,
    version_id: UUID,
    content_digest: str,
) -> str:
    """对象 key 只由服务端按 scope、标识与摘要生成，客户端不能指定。"""

    return (
        f"knowledge/{scope.tenant_id}/{scope.caller_id}/{kb_id}/{document_id}/{version_id}/"
        f"{content_digest.removeprefix('sha256:')}"
    )


@dataclass(frozen=True, slots=True)
class DocumentTextCreate:
    title: str
    mime_type: MimeKind
    content: str

    def request_mapping(self) -> dict[str, object]:
        """幂等请求指纹只含正文摘要，正文本身绝不进入幂等表。"""

        return {
            "title": self.title,
            "mime_type": self.mime_type.value,
            "content_digest": sha256_digest(self.content.encode("utf-8")),
        }


@dataclass(frozen=True, slots=True)
class DocumentIdentity:
    """服务端生成的新文档标识与对象位置。"""

    kb_id: UUID
    document_id: UUID
    version_id: UUID
    content_digest: str
    object_key: str


class DocumentService:
    def __init__(
        self,
        *,
        uow: KnowledgeUnitOfWork,
        clock: Clock,
        objects: ObjectStore,
        scheduler: TaskScheduler,
        capabilities: ProviderCapabilities = CAPABILITIES,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._objects = objects
        self._scheduler = scheduler
        self._capabilities = capabilities

    async def create_from_text(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: DocumentTextCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        """对象写入与业务写入同事务提交；事务任何失败都尽力删除刚写入的对象。"""

        require_scopes(principal, KNOWLEDGE_SCOPE)
        if len(command.content) > self._capabilities.max_document_chars:
            raise InvalidRequest("content exceeds the provider document limit")
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="create_document_from_text",
            idempotency_key=idempotency_key,
            request=command.request_mapping() | {"kb_id": str(kb_id)},
        )
        object_key: str | None = None
        try:
            async with self._uow(scope) as tx:
                opened = await open_idempotency(tx, scope, idempotent)
                if isinstance(opened, CommandResult):
                    return opened
                await active_base_for_update(tx, scope, kb_id)
                now = self._clock.now()
                document_id, version_id = uuid4(), uuid4()
                content = command.content.encode("utf-8")
                content_digest = sha256_digest(content)
                object_key = knowledge_object_key(
                    scope, kb_id, document_id, version_id, content_digest
                )
                await self._objects.put(
                    key=object_key, content=content, content_type=command.mime_type.value
                )
                identity = DocumentIdentity(
                    kb_id, document_id, version_id, content_digest, object_key
                )
                document, version = _new_document(principal, command, identity, content, now)
                await tx.documents.insert(document)
                await tx.documents.insert_version(version)
                for event_type, payload in _version_events(kb_id, document_id, version_id):
                    await tx.events.append(
                        knowledge_event(
                            scope,
                            document_aggregate(str(document_id)),
                            event_type,
                            payload,
                            occurred_at=now,
                        )
                    )
                return await opened.commit(
                    CommandResult(201, document_view(document), False),
                    document_ids=(document_id,),
                )
        except Exception:
            if object_key is not None:
                await self._discard(object_key)
            raise

    async def delete(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> CommandResult:
        """同事务 tombstone、清理幂等副本并排队清理任务；重复删除返回当前视图。"""

        require_scopes(principal, KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE)
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="delete_document",
            idempotency_key=idempotency_key,
            request={"document_id": str(document_id)},
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            existing = await tx.documents.get(scope, document_id)
            if existing is None:
                raise DocumentNotFound()
            kb = await tx.bases.get_for_update(scope, existing.kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
            document = await tx.documents.get_for_update(scope, document_id)
            if document is None:
                raise DocumentNotFound()
            if document.status is DocumentStatus.DELETED:
                return await opened.commit(CommandResult(200, document_view(document), False))
            if kb.status is not KnowledgeBaseStatus.ACTIVE:
                raise KnowledgeBaseNotActive()
            request = CleanupRequest(kb=kb, documents=(document,), now=self._clock.now())
            task, deleted = await document_cleanup(tx, scope, principal, request=request)
            result = await opened.commit(CommandResult(200, document_view(deleted[0]), False))
        self._scheduler.schedule(scope, required_cleanup_task(task).task_id)
        return result

    async def ingest(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask:
        return await self._queue(
            principal, document_id, operation="ingest_document", idempotency_key=idempotency_key
        )

    async def reindex(
        self, principal: KnowledgePrincipal, document_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask:
        return await self._queue(
            principal, document_id, operation="reindex_document", idempotency_key=idempotency_key
        )

    async def _queue(
        self,
        principal: KnowledgePrincipal,
        document_id: UUID,
        *,
        operation: str,
        idempotency_key: str,
    ) -> AcceptedTask:
        """摄入与重新索引都针对 KB 当前 target_index_revision；任务接受后立即调度。"""

        require_scopes(principal, KNOWLEDGE_SCOPE)
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation=operation,
            idempotency_key=idempotency_key,
            request={"document_id": str(document_id)},
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return AcceptedTask(result=opened, task_id=UUID(str(opened.body["task_id"])))
            task = await _queued_ingest(tx, principal, document_id, now=self._clock.now())
            await tx.tasks.insert(task)
            await tx.events.append(task_event(scope, task, task.created_at))
            result = await opened.commit(CommandResult(202, task_view(task), False))
        self._scheduler.schedule(scope, task.task_id)
        return AcceptedTask(result=result, task_id=task.task_id)

    async def _discard(self, key: str) -> None:
        try:
            await self._objects.delete(key=key)
        except Exception as error:
            _LOG.warning("knowledge object discard failed: %s", type(error).__name__)


async def _queued_ingest(
    tx: KnowledgeSession, principal: KnowledgePrincipal, document_id: UUID, *, now: datetime
) -> KnowledgeTask:
    scope = principal.caller
    document = await tx.documents.get(scope, document_id)
    if document is None:
        raise DocumentNotFound()
    if document.status is not DocumentStatus.ACTIVE or document.current_version is None:
        raise DocumentNotActive()
    kb = await tx.bases.get(scope, document.kb_id)
    if kb is None or kb.status is not KnowledgeBaseStatus.ACTIVE:
        raise KnowledgeBaseNotActive()
    return queued_task(
        scope,
        principal,
        spec=TaskSpec(
            kb_id=kb.kb_id,
            kind=TaskKind.INGEST,
            document_ids=(document_id,),
            index_revision=kb.target_index_revision,
            request_hash=digest(
                {"document_id": str(document_id), "index_revision": kb.target_index_revision}
            ),
            now=now,
        ),
    )


def _new_document(
    principal: KnowledgePrincipal,
    command: DocumentTextCreate,
    identity: DocumentIdentity,
    content: bytes,
    now: datetime,
) -> tuple[Document, DocumentVersion]:
    document = Document(
        caller=principal.caller,
        kb_id=identity.kb_id,
        document_id=identity.document_id,
        title=command.title,
        source_kind=SourceKind.TEXT,
        current_version=1,
        status=DocumentStatus.ACTIVE,
        revision=1,
        cleanup_status=CleanupStatus.NOT_REQUIRED,
        created_at=now,
        updated_at=now,
    )
    version = DocumentVersion(
        caller=principal.caller,
        kb_id=identity.kb_id,
        document_id=identity.document_id,
        version_id=identity.version_id,
        version=1,
        content_digest=identity.content_digest,
        mime_type=command.mime_type,
        byte_size=len(content),
        object_key=identity.object_key,
        acl=AclRef.from_actor(principal.actor),
        parse_status=ParseStatus.PENDING,
        created_at=now,
    )
    return document, version


def _version_events(
    kb_id: UUID, document_id: UUID, version_id: UUID
) -> tuple[tuple[str, dict[str, object]], ...]:
    return (
        (
            "knowledge.document.created",
            {"document_id": str(document_id), "kb_id": str(kb_id), "version": 1},
        ),
        (
            "knowledge.document.version_created",
            {"document_id": str(document_id), "version": 1, "version_id": str(version_id)},
        ),
    )
