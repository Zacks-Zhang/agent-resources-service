"""知识库命令对象与共享事务辅助：幂等命令、active KB 行锁。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID

from ars.domains.knowledge.application.unit_of_work import (
    IdempotentCommand,
    KnowledgeSession,
)
from ars.domains.knowledge.domain.enums import KnowledgeBaseStatus, RetrievalMode
from ars.domains.knowledge.domain.errors import KnowledgeBaseNotActive, KnowledgeBaseNotFound
from ars.domains.knowledge.domain.models import IndexConfig, KnowledgeBase
from ars.domains.knowledge.domain.scope import CallerScope

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = [
    "KnowledgeBaseCreate",
    "KnowledgeBasePatch",
    "RetrievalSettings",
    "active_base_for_update",
    "idempotent_command",
]


@dataclass(frozen=True, slots=True)
class RetrievalSettings:
    retrieval_mode: RetrievalMode
    default_top_k: int

    def to_mapping(self) -> dict[str, object]:
        return {"retrieval_mode": self.retrieval_mode.value, "default_top_k": self.default_top_k}


@dataclass(frozen=True, slots=True)
class KnowledgeBaseCreate:
    name: str
    retrieval: RetrievalSettings
    index_config: IndexConfig

    def request_mapping(self) -> dict[str, object]:
        return {
            "name": self.name,
            "retrieval": self.retrieval.to_mapping(),
            "index_config": dict(self.index_config.to_mapping()),
        }


@dataclass(frozen=True, slots=True)
class KnowledgeBasePatch:
    expected_revision: int
    name: str | None
    retrieval: RetrievalSettings | None

    def request_mapping(self) -> dict[str, object]:
        return {
            "expected_revision": self.expected_revision,
            "name": self.name,
            "retrieval": None if self.retrieval is None else self.retrieval.to_mapping(),
        }


def idempotent_command(
    principal: KnowledgePrincipal,
    *,
    operation: str,
    idempotency_key: str,
    request: dict[str, object],
) -> IdempotentCommand:
    return IdempotentCommand(
        operation=operation,
        idempotency_key=idempotency_key,
        request=request,
        principal_digest=principal.owner_digest,
    )


async def active_base_for_update(
    tx: KnowledgeSession, scope: CallerScope, kb_id: UUID
) -> KnowledgeBase:
    """锁 KB 行并要求 active：所有创建文档/修订/删除的写路径先走这里，统一锁顺序。"""

    kb = await tx.bases.get_for_update(scope, kb_id)
    if kb is None:
        raise KnowledgeBaseNotFound()
    if kb.status is not KnowledgeBaseStatus.ACTIVE:
        raise KnowledgeBaseNotActive()
    return kb
