"""路由解析：alias→current_revision→RouteRevision→候选端点，并按请求需求过滤。

alias 不存在或未发布与跨 caller 不可见统一为 AliasNotFound；候选端点缺失为 RouteUnavailable；
模型能力不满足为 CapabilityUnsupported。解析固定到 current_revision，调用期间不随新发布漂移。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ars.domains.model.domain.errors import (
    AliasNotFound,
    CapabilityUnsupported,
    InvalidRequest,
    ModelUnavailable,
    RouteUnavailable,
)
from ars.domains.model.domain.models import Model, ModelCapabilities, ModelEndpoint, RouteRevision
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import ModelSession, UnitOfWork

_CAPABILITIES = ("chat", "embedding", "rerank")


@dataclass(frozen=True, slots=True, kw_only=True)
class RouteRequirements:
    """候选必须满足的需求；本切片的命令不携带 tools/json_schema/vision，但解析保持参数化。"""

    capability: str
    tools: bool
    json_schema: bool
    vision: bool
    data_region: str | None

    def __post_init__(self) -> None:
        if self.capability not in _CAPABILITIES:
            raise ValueError("capability must be chat, embedding or rerank")


@dataclass(frozen=True, slots=True, kw_only=True)
class RouteSnapshot:
    """alias 固定到的 route revision 与其模型。"""

    revision: RouteRevision
    model: Model


@dataclass(frozen=True, slots=True, kw_only=True)
class ResolvedRoute:
    snapshot: RouteSnapshot
    endpoints: tuple[ModelEndpoint, ...]


def requirements(capability: str) -> RouteRequirements:
    return RouteRequirements(
        capability=capability,
        tools=False,
        json_schema=False,
        vision=False,
        data_region=None,
    )


async def load_snapshot(tx: ModelSession, scope: CallerScope, alias: str) -> RouteSnapshot:
    """读取 alias 当前发布；快照不一致（缺 revision 或模型）视为服务不可用。"""

    record = await tx.registry.get_alias(scope, alias)
    if record is None or record.current_revision < 1:
        raise AliasNotFound()
    revision = await tx.registry.get_route_revision(scope, alias, record.current_revision)
    model = await tx.registry.get_model(scope, record.model_id)
    if revision is None or model is None:
        raise ModelUnavailable("route snapshot is inconsistent")
    return RouteSnapshot(revision=revision, model=model)


async def published_snapshots(tx: ModelSession, scope: CallerScope) -> tuple[RouteSnapshot, ...]:
    """当前 caller 已发布路由的全部 alias，按 alias 排序，供目录与 profile 视图共用。"""

    snapshots = []
    for record in await tx.registry.list_aliases(scope):
        if record.current_revision >= 1:
            snapshots.append(await load_snapshot(tx, scope, record.alias))
    return tuple(snapshots)


def capability_supported(capabilities: ModelCapabilities, wanted: RouteRequirements) -> bool:
    base = {
        "chat": capabilities.chat,
        "embedding": capabilities.embedding,
        "rerank": capabilities.rerank,
    }[wanted.capability]
    return (
        base
        and (not wanted.tools or capabilities.tools)
        and (not wanted.json_schema or capabilities.json_schema)
        and (not wanted.vision or capabilities.vision)
    )


async def filter_endpoints(
    tx: ModelSession, scope: CallerScope, snapshot: RouteSnapshot, wanted: RouteRequirements
) -> tuple[ModelEndpoint, ...]:
    """候选端点必须位于 route policy 声明的数据区域，并满足请求的区域要求。"""

    if not capability_supported(snapshot.model.capabilities, wanted):
        raise CapabilityUnsupported()
    region = snapshot.revision.policy.data_region
    endpoints: list[ModelEndpoint] = []
    for candidate in snapshot.revision.candidates:
        endpoint = await tx.registry.get_endpoint(scope, candidate.endpoint_id)
        if endpoint is None:
            raise RouteUnavailable("a route candidate endpoint is not visible")
        if endpoint.data_region == region and (
            wanted.data_region is None or endpoint.data_region == wanted.data_region
        ):
            endpoints.append(endpoint)
    if not endpoints:
        raise RouteUnavailable()
    return tuple(endpoints)


def check_completion_tokens(requested: int | None, model: Model) -> None:
    """max_completion_tokens 超过 alias 上限时在发送上游前拒绝，不改写为另一上限。"""

    if requested is not None and requested > model.max_output_tokens:
        raise InvalidRequest("max_completion_tokens exceeds the alias limit")


class RouteResolver:
    def __init__(self, *, uow: UnitOfWork) -> None:
        self._uow = uow

    async def resolve(
        self, scope: CallerScope, alias: str, wanted: RouteRequirements
    ) -> ResolvedRoute:
        async with self._uow(scope) as tx:
            snapshot = await load_snapshot(tx, scope, alias)
            endpoints = await filter_endpoints(tx, scope, snapshot, wanted)
        return ResolvedRoute(snapshot=snapshot, endpoints=endpoints)


class UnsupportedProfile(InvalidRequest):
    """OpenAI models 视图的 profile 取值不在已开放 profile 内。"""

    code = "unsupported_profile"
    message = "profile must be chat_completions or embeddings"


def profile_filter(profile: str | None) -> Callable[[ModelCapabilities], bool]:
    """None 取已开放 profile 的并集；其他值只接受 chat_completions / embeddings。"""

    if profile is None:
        return lambda capabilities: capabilities.chat or capabilities.embedding
    if profile == "chat_completions":
        return lambda capabilities: capabilities.chat
    if profile == "embeddings":
        return lambda capabilities: capabilities.embedding
    raise UnsupportedProfile()
