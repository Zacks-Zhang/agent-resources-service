"""组合根：用基础设施与 providers 装配 KnowledgeServices（api 可依赖三者）。"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.knowledge.api.auth import KernelActorVerifier
from ars.domains.knowledge.application.services import (
    ApplicationKnowledgeServices,
    KnowledgeServices,
    ServiceOptions,
)
from ars.domains.knowledge.domain.ports import Clock, ObjectStore
from ars.domains.knowledge.infrastructure import PostgresKnowledgeUnitOfWork

__all__ = ["KnowledgeServiceDependencies", "build_services"]


@dataclass(frozen=True, slots=True)
class KnowledgeServiceDependencies:
    """组装知识服务所需的全部端口。

    objects 是已配置好的对象存储（生产为 S3ObjectStore）；cursor_key 与 caller-scope HMAC
    密钥共用同一密钥材料。未提供 actor_verifier 时按默认 audience 从数据库事实源装配。
    """

    factory: async_sessionmaker[AsyncSession]
    clock: Clock
    objects: ObjectStore
    cursor_key: bytes
    options: ServiceOptions = field(default_factory=ServiceOptions)


def build_services(deps: KnowledgeServiceDependencies) -> KnowledgeServices:
    """用真实端口组装应用服务；router 只依赖返回的协议。"""

    options = deps.options
    verifier = (
        options.actor_verifier
        if options.actor_verifier is not None
        else KernelActorVerifier.from_factory(deps.factory)
    )
    return ApplicationKnowledgeServices(
        uow=PostgresKnowledgeUnitOfWork(deps.factory),
        clock=deps.clock,
        objects=deps.objects,
        cursor_key=deps.cursor_key,
        options=ServiceOptions(
            actor_verifier=verifier,
            schedule_background=options.schedule_background,
            retrieval_timeout_ms=options.retrieval_timeout_ms,
            upload_url_ttl_seconds=options.upload_url_ttl_seconds,
        ),
    )
