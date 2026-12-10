"""摄入任务执行：parse → chunk → index → publish，带 lease/fencing。

事务边界：claim 单独提交；对象读取与解析在事务外；进度、chunk 写入、指针发布与终态都在
以任务行 CAS（owner/lease_epoch/fencing_epoch）写回的事务内完成，租约失配抛 StaleLease
且整个事务回滚，旧 worker 永远不能发布指针。
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from uuid import UUID, uuid4

from ars.domains.knowledge.application.cleanup import CleanupRunner, FailureHook
from ars.domains.knowledge.application.tasks import task_event
from ars.domains.knowledge.application.unit_of_work import KnowledgeSession, KnowledgeUnitOfWork
from ars.domains.knowledge.application.worker_support import (
    RESULT_PREFIX,
    ChunkContext,
    Failure,
    Prepared,
    ensure_owned,
    required_index_revision,
    stage_update,
    terminal,
)
from ars.domains.knowledge.domain.enums import (
    DocumentStatus,
    IndexRevisionStatus,
    KnowledgeBaseStatus,
    ParseStatus,
    StageName,
    StageStatus,
    TaskKind,
)
from ars.domains.knowledge.domain.errors import (
    IndexRevisionNotFound,
    KnowledgeBaseNotFound,
    ObjectTooLarge,
    ObjectUnavailable,
    StaleLease,
)
from ars.domains.knowledge.domain.events import kb_aggregate, knowledge_event
from ars.domains.knowledge.domain.models import Chunk, DocumentVersion, IndexConfig, KnowledgeBase
from ars.domains.knowledge.domain.ports import Clock, ObjectStore
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.knowledge.domain.tasks import FailedDocument, KnowledgeTask, StageProgress
from ars.domains.knowledge.providers.capabilities import MAX_UPLOAD_BYTES
from ars.domains.knowledge.providers.parsing import ChunkDraft, ParseError, parse_and_chunk
from ars.kernel.events.models import digest

__all__ = ["KnowledgeWorker", "chunk_digest"]

LEASE_SECONDS = 60


def chunk_digest(config_digest: str, version_id: UUID, draft: ChunkDraft) -> str:
    """chunk 幂等身份：同版本、同配置、同内容与偏移必然得到同一 digest。"""

    return digest(
        {
            "config_digest": config_digest,
            "version_id": str(version_id),
            "ordinal": draft.ordinal,
            "content": draft.content,
            "structure_path": draft.structure_path,
            "start_offset": draft.start_offset,
            "end_offset": draft.end_offset,
        }
    )


class KnowledgeWorker:
    def __init__(self, *, uow: KnowledgeUnitOfWork, clock: Clock, objects: ObjectStore) -> None:
        self._uow = uow
        self._clock = clock
        self._objects = objects
        self._cleanup = CleanupRunner(uow=uow, clock=clock, objects=objects)

    async def run_once(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        lease_seconds: int = LEASE_SECONDS,
    ) -> KnowledgeTask | None:
        """认领失败返回 None；认领成功后按任务类型执行，StaleLease 原样抛给调用方。"""

        now = self._clock.now()
        async with self._uow(scope) as tx:
            claimed = await tx.tasks.claim(
                scope, task_id, owner=owner, now=now, lease_seconds=lease_seconds
            )
            if claimed is not None:
                await tx.events.append(task_event(scope, claimed, now))
        if claimed is None:
            return None
        if claimed.kind is TaskKind.CLEANUP:
            return await self._cleanup.run(scope, claimed, owner, fail=self._fail)
        return await self._ingest(scope, claimed, owner)

    async def _ingest(
        self, scope: CallerScope, claimed: KnowledgeTask, owner: str
    ) -> KnowledgeTask:
        try:
            prepared = await self._prepare(scope, claimed)
        except Failure as failure:
            return await self._fail(scope, claimed, owner, failure)
        try:
            progressed = await self._index(scope, claimed, owner, prepared)
        except StaleLease:
            raise
        except Exception:
            return await self._fail(scope, claimed, owner, Failure(StageName.INDEX, "index_failed"))
        return await self._publish(scope, progressed, owner)

    async def _prepare(self, scope: CallerScope, task: KnowledgeTask) -> Prepared:
        """事务外：读取版本与配置、读取对象、严格解码并确定性切分。"""

        version, config = await self._load(scope, task)
        text = await self._read_text(version)
        try:
            drafts = parse_and_chunk(text, version.mime_type, config)
        except ParseError:
            raise Failure(StageName.PARSE, "document_unparseable") from None
        return Prepared(version, drafts, config)

    async def _load(
        self, scope: CallerScope, task: KnowledgeTask
    ) -> tuple[DocumentVersion, IndexConfig]:
        async with self._uow(scope) as tx:
            document = await tx.documents.get(scope, task.document_ids[0])
            if (
                document is None
                or document.status is not DocumentStatus.ACTIVE
                or document.current_version is None
            ):
                raise Failure(StageName.PARSE, "document_not_active")
            versions = await tx.documents.list_versions(scope, document.document_id)
            version = next(
                (item for item in versions if item.version == document.current_version), None
            )
            if version is None:
                raise Failure(StageName.PARSE, "document_version_not_found")
            index_revision = required_index_revision(task.index_revision)
            revision = await tx.index_revisions.get(scope, task.kb_id, index_revision)
            if revision is None:
                raise Failure(StageName.PARSE, "index_revision_not_found")
            return version, revision.config

    async def _read_text(self, version: DocumentVersion) -> str:
        """事务外读取对象：读取失败与解码失败都是稳定的文档级错误码。"""

        try:
            stored = await self._objects.get(key=version.object_key, max_bytes=MAX_UPLOAD_BYTES + 1)
        except (ObjectUnavailable, ObjectTooLarge):
            raise Failure(StageName.PARSE, "object_unavailable") from None
        try:
            return stored.data.decode("utf-8")
        except UnicodeDecodeError:
            raise Failure(StageName.PARSE, "document_encoding_unsupported") from None

    async def _index(
        self, scope: CallerScope, claimed: KnowledgeTask, owner: str, prepared: Prepared
    ) -> KnowledgeTask:
        """parse/chunk/index 阶段与进度同事务；insert_many 只补未完成 chunk。"""

        index_revision = required_index_revision(claimed.index_revision)
        now = self._clock.now()
        context = ChunkContext(index_revision, prepared.config.config_digest, now)
        chunks = tuple(_chunk(scope, prepared.version, draft, context) for draft in prepared.drafts)
        async with self._uow(scope) as tx:
            ensure_owned(await tx.tasks.get(scope, claimed.task_id), claimed, owner)
            await tx.documents.set_parse_status(
                scope, prepared.version.version_id, status=ParseStatus.PARSED.value
            )
            await tx.chunks.insert_many(scope, chunks)
            progressed = _progressed(claimed, prepared.drafts, now)
            await tx.tasks.save(scope, progressed, owner=owner)
            return progressed

    async def _publish(self, scope: CallerScope, task: KnowledgeTask, owner: str) -> KnowledgeTask:
        """锁 KB 行后再校验租约；仅当 KB 仍以任务的 index revision 为 target 时发布指针。"""

        index_revision = required_index_revision(task.index_revision)
        now = self._clock.now()
        async with self._uow(scope) as tx:
            kb = await tx.bases.get_for_update(scope, task.kb_id)
            if kb is None:
                raise KnowledgeBaseNotFound()
            ensure_owned(await tx.tasks.get(scope, task.task_id), task, owner)
            published = await self._publish_pointer(tx, scope, kb, index_revision, now)
            finished = terminal(
                stage_update(
                    task, StageProgress(StageName.PUBLISH, StageStatus.SUCCEEDED), now=now
                ),
                now=now,
                result_ref=(
                    f"{RESULT_PREFIX}/{task.task_id}/result"
                    f"?published={'true' if published else 'false'}"
                ),
                error_code=None,
            )
            await tx.tasks.save(scope, finished, owner=owner)
            await tx.events.append(task_event(scope, finished, now))
        return finished

    async def _publish_pointer(
        self,
        tx: KnowledgeSession,
        scope: CallerScope,
        kb: KnowledgeBase,
        index_revision: int,
        now: datetime,
    ) -> bool:
        """发布指针：revision → published，原 published → superseded，KB revision +1 并发事件。"""

        if (
            kb.status is not KnowledgeBaseStatus.ACTIVE
            or kb.target_index_revision != index_revision
        ):
            return False
        revision = await tx.index_revisions.get(scope, kb.kb_id, index_revision)
        if revision is None:
            raise IndexRevisionNotFound()
        await tx.index_revisions.set_status(
            scope, revision, status=IndexRevisionStatus.PUBLISHED.value, published_at=now
        )
        previous = kb.published_index_revision
        if previous is not None and previous != index_revision:
            old = await tx.index_revisions.get(scope, kb.kb_id, previous)
            if old is None:
                raise IndexRevisionNotFound()
            await tx.index_revisions.set_status(
                scope, old, status=IndexRevisionStatus.SUPERSEDED.value, published_at=None
            )
        updated = replace(
            kb, published_index_revision=index_revision, revision=kb.revision + 1, updated_at=now
        )
        await tx.bases.update(updated, expected_revision=kb.revision)
        await tx.events.append(
            knowledge_event(
                scope,
                kb_aggregate(str(kb.kb_id)),
                "knowledge.kb.index_published",
                {
                    "kb_id": str(kb.kb_id),
                    "index_revision": index_revision,
                    "revision": updated.revision,
                },
                occurred_at=now,
            )
        )
        return True

    async def _fail(
        self,
        scope: CallerScope,
        claimed: KnowledgeTask,
        owner: str,
        failure: Failure,
        *,
        hook: FailureHook | None = None,
    ) -> KnowledgeTask:
        """任何阶段失败：对应 stage failed、failed_documents 与 task.failed 事件同事务落库。"""

        failed_document = (
            claimed.document_ids[0] if failure.document_id is None else failure.document_id
        )
        now = self._clock.now()
        async with self._uow(scope) as tx:
            ensure_owned(await tx.tasks.get(scope, claimed.task_id), claimed, owner)
            if failure.stage is StageName.PARSE:
                await self._mark_parse_failed(tx, scope, failed_document)
            failed_stage = stage_update(
                claimed,
                StageProgress(failure.stage, StageStatus.FAILED, error_code=failure.code),
                now=now,
            )
            failed = replace(
                terminal(failed_stage, now=now, result_ref=None, error_code=failure.code),
                failed_documents=(FailedDocument(failed_document, failure.code),),
            )
            await tx.tasks.save(scope, failed, owner=owner)
            await tx.events.append(task_event(scope, failed, now))
            if hook is not None:
                await hook(tx)
        return failed

    @staticmethod
    async def _mark_parse_failed(
        tx: KnowledgeSession, scope: CallerScope, document_id: UUID
    ) -> None:
        document = await tx.documents.get(scope, document_id)
        if document is None or document.current_version is None:
            return
        for version in await tx.documents.list_versions(scope, document_id):
            if version.version == document.current_version:
                await tx.documents.set_parse_status(
                    scope, version.version_id, status=ParseStatus.FAILED.value
                )
                return


def _progressed(
    task: KnowledgeTask, drafts: tuple[ChunkDraft, ...], now: datetime
) -> KnowledgeTask:
    count = len(drafts)
    parsed = task.with_stage(StageProgress(StageName.PARSE, StageStatus.SUCCEEDED))
    chunked = parsed.with_stage(
        StageProgress(StageName.CHUNK, StageStatus.SUCCEEDED, processed=count, total=count)
    )
    indexed = chunked.with_stage(
        StageProgress(StageName.INDEX, StageStatus.SUCCEEDED, processed=count, total=count)
    )
    return replace(indexed, updated_at=now)


def _chunk(
    scope: CallerScope, version: DocumentVersion, draft: ChunkDraft, context: ChunkContext
) -> Chunk:
    return Chunk(
        caller=scope,
        kb_id=version.kb_id,
        document_id=version.document_id,
        version_id=version.version_id,
        index_revision=context.index_revision,
        chunk_id=uuid4(),
        ordinal=draft.ordinal,
        content=draft.content,
        structure_path=draft.structure_path,
        start_offset=draft.start_offset,
        end_offset=draft.end_offset,
        token_count=draft.token_count,
        chunk_digest=chunk_digest(context.config_digest, version.version_id, draft),
        created_at=context.now,
    )
