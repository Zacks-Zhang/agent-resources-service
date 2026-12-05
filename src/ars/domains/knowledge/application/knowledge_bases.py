"""知识库用例：创建/读取/列表/修订/删除（tombstone）/index revision 与能力视图。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from ars.domains.knowledge.application.access import (
    KNOWLEDGE_ADMIN_SCOPE,
    KNOWLEDGE_SCOPE,
    require_scopes,
)
from ars.domains.knowledge.application.kb_commands import (
    KnowledgeBaseCreate,
    KnowledgeBasePatch,
    active_base_for_update,
    idempotent_command,
)
from ars.domains.knowledge.application.pagination import (
    KNOWLEDGE_BASES_OPERATION,
    cursor_after,
    cursor_context,
    list_page,
)
from ars.domains.knowledge.application.tasks import (
    CleanupRequest,
    TaskScheduler,
    document_cleanup,
)
from ars.domains.knowledge.application.unit_of_work import (
    CommandResult,
    KnowledgeUnitOfWork,
    open_idempotency,
)
from ars.domains.knowledge.application.views import (
    capabilities_view,
    index_revision_list_view,
    index_revision_view,
    kb_view,
)
from ars.domains.knowledge.domain.enums import (
    CleanupStatus,
    IndexRevisionStatus,
    KnowledgeBaseStatus,
    RetrievalMode,
)
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    IndexRevisionConflict,
    KnowledgeBaseNotFound,
    RevisionConflict,
)
from ars.domains.knowledge.domain.events import kb_aggregate, knowledge_event
from ars.domains.knowledge.domain.models import IndexConfig, IndexRevision, KnowledgeBase
from ars.domains.knowledge.domain.ports import DEFAULT_PAGE_SIZE, Clock, ListRequest
from ars.domains.knowledge.providers.capabilities import CAPABILITIES, ProviderCapabilities
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = ["KnowledgeBaseService"]


class KnowledgeBaseService:
    def __init__(
        self,
        *,
        uow: KnowledgeUnitOfWork,
        clock: Clock,
        scheduler: TaskScheduler,
        cursor_key: bytes,
        capabilities: ProviderCapabilities = CAPABILITIES,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._scheduler = scheduler
        self._cursor_key = cursor_key
        self._capabilities = capabilities

    async def capabilities(
        self, principal: KnowledgePrincipal, kb_id: UUID | None = None
    ) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        kb = None
        if kb_id is not None:
            async with self._uow(principal.caller) as tx:
                kb = await tx.bases.get(principal.caller, kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
        return capabilities_view(self._capabilities, kb)

    async def create(
        self,
        principal: KnowledgePrincipal,
        command: KnowledgeBaseCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        require_scopes(principal, KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE)
        self._ensure_retrieval_mode(command.retrieval.retrieval_mode)
        scope = principal.caller
        now = self._clock.now()
        kb_id = uuid4()
        idempotent = idempotent_command(
            principal,
            operation="create_knowledge_base",
            idempotency_key=idempotency_key,
            request=command.request_mapping(),
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            kb = KnowledgeBase(
                caller=scope,
                kb_id=kb_id,
                name=command.name,
                retrieval_mode=command.retrieval.retrieval_mode,
                default_top_k=command.retrieval.default_top_k,
                target_index_revision=1,
                published_index_revision=None,
                status=KnowledgeBaseStatus.ACTIVE,
                revision=1,
                cleanup_status=CleanupStatus.NOT_REQUIRED,
                created_at=now,
                updated_at=now,
            )
            revision = IndexRevision(
                caller=scope,
                kb_id=kb_id,
                index_revision=1,
                config=command.index_config,
                status=IndexRevisionStatus.BUILDING,
                created_at=now,
            )
            await tx.bases.insert(kb)
            await tx.index_revisions.insert(revision)
            await tx.events.append(
                knowledge_event(
                    scope,
                    kb_aggregate(str(kb_id)),
                    "knowledge.kb.created",
                    {"kb_id": str(kb_id), "revision": 1, "target_index_revision": 1},
                    occurred_at=now,
                )
            )
            return await opened.commit(CommandResult(201, kb_view(kb), False))

    async def get(self, principal: KnowledgePrincipal, kb_id: UUID) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        async with self._uow(principal.caller) as tx:
            kb = await tx.bases.get(principal.caller, kb_id)
        if kb is None:
            raise KnowledgeBaseNotFound()
        return kb_view(kb)

    async def list(
        self,
        principal: KnowledgePrincipal,
        *,
        limit: int = DEFAULT_PAGE_SIZE,
        cursor: str | None = None,
    ) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        now = self._clock.now()
        context = cursor_context(
            principal,
            operation=KNOWLEDGE_BASES_OPERATION,
            filters={},
            view_digest=digest({"view": "knowledge_bases"}),
        )
        after = cursor_after(self._cursor_key, cursor, context, now=now)
        async with self._uow(principal.caller) as tx:
            rows = await tx.bases.list(principal.caller, ListRequest(limit=limit + 1, after=after))
        return list_page(
            self._cursor_key,
            context,
            [(kb.kb_id, kb_view(kb)) for kb in rows],
            limit=limit,
            now=now,
        )

    async def patch(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: KnowledgeBasePatch,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        require_scopes(principal, KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE)
        if command.retrieval is not None:
            self._ensure_retrieval_mode(command.retrieval.retrieval_mode)
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="patch_knowledge_base",
            idempotency_key=idempotency_key,
            request=command.request_mapping() | {"kb_id": str(kb_id)},
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            kb = await active_base_for_update(tx, scope, kb_id)
            if kb.revision != command.expected_revision:
                raise RevisionConflict(
                    details={
                        "current_revision": kb.revision,
                        "expected_revision": command.expected_revision,
                    }
                )
            updated = self._patched(kb, command, now=self._clock.now())
            await tx.bases.update(updated, expected_revision=kb.revision)
            await tx.events.append(
                knowledge_event(
                    scope,
                    kb_aggregate(str(kb_id)),
                    "knowledge.kb.updated",
                    {"kb_id": str(kb_id), "revision": updated.revision},
                    occurred_at=updated.updated_at,
                )
            )
            return await opened.commit(CommandResult(200, kb_view(updated), False))

    async def delete(
        self, principal: KnowledgePrincipal, kb_id: UUID, *, idempotency_key: str
    ) -> CommandResult:
        """同事务 tombstone 全部文档、删除幂等副本并排队一个覆盖全部文档的清理任务。"""

        require_scopes(principal, KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE)
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="delete_knowledge_base",
            idempotency_key=idempotency_key,
            request={"kb_id": str(kb_id)},
        )
        task_id: UUID | None = None
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            kb = await tx.bases.get_for_update(scope, kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
            now = self._clock.now()
            if kb.status is KnowledgeBaseStatus.DELETED:
                return await opened.commit(CommandResult(200, kb_view(kb), False))
            documents = await tx.documents.list_all_for_update(scope, kb_id)
            document_ids = tuple(document.document_id for document in documents)
            task, _ = await document_cleanup(
                tx,
                scope,
                principal,
                request=CleanupRequest(kb=kb, documents=documents, now=now),
            )
            task_id = None if task is None else task.task_id
            deleted = replace(
                kb,
                status=KnowledgeBaseStatus.DELETED,
                cleanup_status=(
                    CleanupStatus.PENDING if task is not None else CleanupStatus.CONFIRMED
                ),
                tombstoned_at=now,
                revision=kb.revision + 1,
                updated_at=now,
            )
            await tx.bases.update(deleted, expected_revision=kb.revision)
            await tx.events.append(
                knowledge_event(
                    scope,
                    kb_aggregate(str(kb_id)),
                    "knowledge.kb.deleted",
                    {
                        "kb_id": str(kb_id),
                        "revision": deleted.revision,
                        "document_count": len(document_ids),
                    },
                    occurred_at=now,
                )
            )
            result = await opened.commit(CommandResult(200, kb_view(deleted), False))
        if task_id is not None:
            self._scheduler.schedule(scope, task_id)
        return result

    async def create_index_revision(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        index_config: IndexConfig,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        require_scopes(principal, KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE)
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="create_index_revision",
            idempotency_key=idempotency_key,
            request={"kb_id": str(kb_id), "index_config": dict(index_config.to_mapping())},
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            kb = await active_base_for_update(tx, scope, kb_id)
            latest = await tx.index_revisions.latest(scope, kb_id)
            if latest is not None and latest.config_digest == index_config.config_digest:
                raise IndexRevisionConflict(details={"config_digest": index_config.config_digest})
            now = self._clock.now()
            number = kb.target_index_revision + 1
            revision = IndexRevision(
                caller=scope,
                kb_id=kb_id,
                index_revision=number,
                config=index_config,
                status=IndexRevisionStatus.BUILDING,
                created_at=now,
            )
            updated = replace(
                kb, target_index_revision=number, revision=kb.revision + 1, updated_at=now
            )
            await tx.index_revisions.insert(revision)
            await tx.bases.update(updated, expected_revision=kb.revision)
            await tx.events.append(
                knowledge_event(
                    scope,
                    kb_aggregate(str(kb_id)),
                    "knowledge.kb.updated",
                    {
                        "kb_id": str(kb_id),
                        "revision": updated.revision,
                        "target_index_revision": number,
                    },
                    occurred_at=now,
                )
            )
            return await opened.commit(CommandResult(201, index_revision_view(revision), False))

    async def list_index_revisions(
        self, principal: KnowledgePrincipal, kb_id: UUID
    ) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        async with self._uow(principal.caller) as tx:
            kb = await tx.bases.get(principal.caller, kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
            revisions = await tx.index_revisions.list(principal.caller, kb_id)
        return index_revision_list_view(kb_id, revisions)

    def _ensure_retrieval_mode(self, mode: RetrievalMode) -> None:
        if mode.value not in self._capabilities.retrieval_modes:
            raise CapabilityUnsupported("retrieval mode is not supported by the provider")

    @staticmethod
    def _patched(kb: KnowledgeBase, command: KnowledgeBasePatch, *, now: datetime) -> KnowledgeBase:
        return replace(
            kb,
            name=kb.name if command.name is None else command.name,
            retrieval_mode=(
                kb.retrieval_mode if command.retrieval is None else command.retrieval.retrieval_mode
            ),
            default_top_k=(
                kb.default_top_k if command.retrieval is None else command.retrieval.default_top_k
            ),
            revision=kb.revision + 1,
            updated_at=now,
        )
