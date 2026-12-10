"""全文检索：每个 KB 单独 SQL 下推 ACL、跨 KB 分组保留原始 score、返回前二次校验。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

import asyncpg

from ars.domains.knowledge.application.access import KNOWLEDGE_SCOPE, require_scopes
from ars.domains.knowledge.application.unit_of_work import KnowledgeSession, KnowledgeUnitOfWork
from ars.domains.knowledge.application.views import HitContext, retrieval_view
from ars.domains.knowledge.domain.enums import (
    KnowledgeBaseStatus,
    RetrievalMode,
    ScoreKind,
)
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    DocumentNotFound,
    IndexNotReady,
    IndexRevisionNotFound,
    KnowledgeBaseNotFound,
    RetrievalTimeout,
)
from ars.domains.knowledge.domain.models import PROVIDER_ID
from ars.domains.knowledge.domain.ports import Clock
from ars.domains.knowledge.domain.retrieval import (
    RecordedHit,
    RetrievalGroup,
    RetrievalQuery,
    RetrievalRecord,
    VersionCheck,
)
from ars.domains.knowledge.domain.scope import AclRef, AclVisibility, CallerScope
from ars.domains.knowledge.providers.capabilities import CAPABILITIES, ProviderCapabilities
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = ["RetrievalRequest", "RetrievalService", "canceled_by_timeout"]

_TIMEOUT_SQLSTATE = "57014"
_MAX_CHAIN = 8


@dataclass(frozen=True, slots=True)
class RetrievalRequest:
    """检索输入：kb_ids 保持请求顺序；filter 只能收窄已验证 actor，不能扩展。"""

    kb_ids: tuple[UUID, ...]
    query: str
    user: Mapping[str, str] | None
    agent: Mapping[str, str] | None
    session: Mapping[str, str] | None
    top_k: int
    retrieval_mode: str
    score_threshold: float
    index_revision: int | None
    rerank: bool


def canceled_by_timeout(error: BaseException) -> bool:
    """沿 __cause__/orig 链识别 statement_timeout 取消：兼容裸 asyncpg 与 SQLAlchemy 包装。"""

    current: BaseException | None = error
    for _ in range(_MAX_CHAIN):
        if current is None:
            return False
        if isinstance(current, asyncpg.exceptions.QueryCanceledError):
            return True
        if getattr(current, "sqlstate", None) == _TIMEOUT_SQLSTATE:
            return True
        current = current.__cause__ or _wrapped(current)
    return False


def _wrapped(error: BaseException) -> BaseException | None:
    orig = getattr(error, "orig", None)
    return orig if isinstance(orig, BaseException) else None


class RetrievalService:
    def __init__(
        self,
        *,
        uow: KnowledgeUnitOfWork,
        clock: Clock,
        timeout_ms: int,
        capabilities: ProviderCapabilities = CAPABILITIES,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._timeout_ms = timeout_ms
        self._capabilities = capabilities

    async def query(
        self, principal: KnowledgePrincipal, request: RetrievalRequest
    ) -> dict[str, object]:
        """任何一个 KB 未就绪即整个请求失败；超时映射为 504 且不留下检索记录。"""

        require_scopes(principal, KNOWLEDGE_SCOPE)
        if request.rerank:
            raise CapabilityUnsupported("rerank is not supported by builtin-knowledge")
        if request.retrieval_mode not in self._capabilities.retrieval_modes:
            raise CapabilityUnsupported("retrieval mode is not supported by the provider")
        narrowed = AclVisibility.narrow(
            AclRef.from_actor(principal.actor),
            user=request.user,
            agent=request.agent,
            session=request.session,
        )
        scope = principal.caller
        try:
            async with self._uow(scope) as tx:
                return await self._query(tx, scope, request, narrowed)
        except Exception as error:
            if canceled_by_timeout(error):
                raise RetrievalTimeout() from None
            raise

    async def _query(
        self,
        tx: KnowledgeSession,
        scope: CallerScope,
        request: RetrievalRequest,
        narrowed: AclVisibility,
    ) -> dict[str, object]:
        plan = await self._plan(tx, scope, request)
        groups = [
            RetrievalGroup(
                kb_id,
                revision,
                ScoreKind.TS_RANK_CD,
                await tx.search.search(
                    scope,
                    RetrievalQuery(
                        kb_id=kb_id,
                        index_revision=revision,
                        acl=narrowed,
                        query=request.query,
                        top_k=request.top_k,
                        score_threshold=request.score_threshold,
                        retrieval_mode=RetrievalMode.FULLTEXT,
                        statement_timeout_ms=self._timeout_ms,
                    ),
                ),
            )
            for kb_id, revision in plan
        ]
        checked, dropped = await self._second_check(tx, scope, narrowed, groups)
        contexts = await self._contexts(tx, scope, checked)
        now = self._clock.now()
        second_check = "passed" if dropped == 0 else f"dropped:{dropped}"
        record = RetrievalRecord(
            caller=scope,
            record_id=uuid4(),
            query_digest=digest(request.query),
            query_length=len(request.query),
            kb_ids=tuple(kb_id for kb_id, _ in plan),
            index_revisions={str(kb_id): revision for kb_id, revision in plan},
            filter=narrowed.cache_identity(),
            top_k=request.top_k,
            score_threshold=request.score_threshold,
            retrieval_mode=RetrievalMode.FULLTEXT,
            score_kind=ScoreKind.TS_RANK_CD,
            hits=tuple(
                RecordedHit(group.kb_id, group.index_revision, hit.chunk.chunk_id, hit.score)
                for group in checked
                for hit in group.hits
            ),
            provider_id=PROVIDER_ID,
            diagnostics={"second_check": second_check, "dropped": dropped},
            created_at=now,
        )
        await tx.records.insert(record)
        return retrieval_view(
            record,
            checked,
            contexts,
            second_check=second_check,
            statement_timeout_ms=self._timeout_ms,
        )

    async def _plan(
        self, tx: KnowledgeSession, scope: CallerScope, request: RetrievalRequest
    ) -> list[tuple[UUID, int]]:
        """每个 KB 使用其 published index revision；显式 revision 必须与之相等。"""

        plan: list[tuple[UUID, int]] = []
        for kb_id in dict.fromkeys(request.kb_ids):
            kb = await tx.bases.get(scope, kb_id)
            if kb is None or kb.status is not KnowledgeBaseStatus.ACTIVE:
                raise KnowledgeBaseNotFound()
            published = kb.published_index_revision
            if request.index_revision is not None and request.index_revision != published:
                if await tx.index_revisions.get(scope, kb_id, request.index_revision) is None:
                    raise IndexRevisionNotFound(
                        details={"kb_id": str(kb_id), "index_revision": request.index_revision}
                    )
                raise IndexNotReady(
                    details={
                        "kb_id": str(kb_id),
                        "index_revision": request.index_revision,
                        "published_index_revision": published,
                    }
                )
            if published is None:
                raise IndexNotReady(details={"kb_id": str(kb_id)})
            plan.append((kb_id, published))
        return plan

    async def _second_check(
        self,
        tx: KnowledgeSession,
        scope: CallerScope,
        narrowed: AclVisibility,
        groups: list[RetrievalGroup],
    ) -> tuple[list[RetrievalGroup], int]:
        """按命中 version 重新读取可见性；不通过的命中丢弃并计数。"""

        version_ids = tuple(
            dict.fromkeys(hit.chunk.version_id for group in groups for hit in group.hits)
        )
        if not version_ids:
            return _regroup(groups, frozenset()), 0
        visible = set(
            await tx.search.visible_version_ids(scope, VersionCheck(version_ids, narrowed))
        )
        checked = _regroup(groups, frozenset(visible))
        dropped = sum(len(group.hits) for group in groups) - sum(
            len(group.hits) for group in checked
        )
        return checked, dropped

    async def _contexts(
        self, tx: KnowledgeSession, scope: CallerScope, groups: list[RetrievalGroup]
    ) -> dict[UUID, HitContext]:
        contexts: dict[UUID, HitContext] = {}
        for group in groups:
            for hit in group.hits:
                if hit.chunk.version_id in contexts:
                    continue
                document = await tx.documents.get(scope, hit.chunk.document_id)
                version = await tx.documents.get_version(scope, hit.chunk.version_id)
                if document is None or version is None:
                    raise DocumentNotFound()
                contexts[hit.chunk.version_id] = HitContext(document, version)
        return contexts


def _regroup(groups: list[RetrievalGroup], visible: frozenset[UUID]) -> list[RetrievalGroup]:
    """保留每个 KB 的分组（即使为空），只过滤未通过二次校验的命中。"""

    return [
        RetrievalGroup(
            group.kb_id,
            group.index_revision,
            group.score_kind,
            tuple(hit for hit in group.hits if hit.chunk.version_id in visible),
        )
        for group in groups
    ]
