"""worker 共享辅助：阶段失败、租约预检、终态与阶段进度写回、摄入输入与 chunk 构造上下文。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from uuid import UUID

from ars.domains.knowledge.domain.enums import StageName, TaskStatus
from ars.domains.knowledge.domain.errors import KnowledgeUnavailable, StaleLease
from ars.domains.knowledge.domain.models import DocumentVersion, IndexConfig
from ars.domains.knowledge.domain.tasks import KnowledgeTask, StageProgress
from ars.domains.knowledge.providers.parsing import ChunkDraft

__all__ = [
    "RESULT_PREFIX",
    "ChunkContext",
    "Failure",
    "Prepared",
    "ensure_owned",
    "required_cleanup_task",
    "required_index_revision",
    "stage_update",
    "terminal",
]

RESULT_PREFIX = "ars://knowledge/tasks"


class Failure(Exception):
    """某个阶段以稳定错误码失败；消息不含正文。"""

    def __init__(self, stage: StageName, code: str, document_id: UUID | None = None) -> None:
        super().__init__(code)
        self.stage = stage
        self.code = code
        self.document_id = document_id


@dataclass(frozen=True, slots=True)
class Prepared:
    """事务外准备好的摄入输入：版本、切分草稿与完整索引配置。"""

    version: DocumentVersion
    drafts: tuple[ChunkDraft, ...]
    config: IndexConfig


@dataclass(frozen=True, slots=True)
class ChunkContext:
    """构造 Chunk 所需的版本外信息。"""

    index_revision: int
    config_digest: str
    now: datetime


def required_index_revision(value: int | None) -> int:
    """摄入任务的 index_revision 由模型与数据库约束保证非空；不一致即失败关闭。"""

    if value is None:
        raise KnowledgeUnavailable("ingest task is missing its index revision")
    return value


def required_cleanup_task(task: KnowledgeTask | None) -> KnowledgeTask:
    """非空文档集合的 tombstone 必然排队清理任务；缺失即锁内状态不一致，失败关闭。"""

    if task is None:
        raise KnowledgeUnavailable("document tombstone did not queue a cleanup task")
    return task


def ensure_owned(current: KnowledgeTask | None, claimed: KnowledgeTask, owner: str) -> None:
    """非锁定预检：提前发现租约已易主；最终仍以 save 的 CAS 为准。"""

    if (
        current is None
        or current.lease_owner != owner
        or current.lease_epoch != claimed.lease_epoch
        or current.fencing_epoch != claimed.fencing_epoch
    ):
        raise StaleLease()


def terminal(
    task: KnowledgeTask, *, now: datetime, result_ref: str | None, error_code: str | None
) -> KnowledgeTask:
    """写入终态并释放租约：成功必须有 result_ref，失败必须有 error_code。"""

    return replace(
        task,
        status=TaskStatus.SUCCEEDED if error_code is None else TaskStatus.FAILED,
        result_ref=result_ref,
        error_code=error_code,
        finished_at=now,
        updated_at=now,
        lease_owner=None,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
    )


def stage_update(task: KnowledgeTask, stage: StageProgress, *, now: datetime) -> KnowledgeTask:
    """替换一个阶段并按已完成阶段重算 basis_points。"""

    return replace(task.with_stage(stage), updated_at=now)
