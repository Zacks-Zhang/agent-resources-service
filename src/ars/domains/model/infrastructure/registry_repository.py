"""注册表仓储：caller 内的模型、端点、alias 与 route revision。

写入依赖会话绑定的 RLS 身份；读取显式校验 scope。publish_route 在同一事务内完成
alias 自动创建、alias 行锁、revision=max+1 分配与 current_revision 更新。
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.model.domain.errors import InvalidRequest
from ars.domains.model.domain.models import Model, ModelAlias, ModelEndpoint, RouteRevision
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import RoutePublication

from ._rows import (
    alias_from_row,
    endpoint_from_row,
    endpoint_parameters,
    model_from_row,
    model_parameters,
    route_revision_from_row,
    route_revision_parameters,
)
from ._session import ensure_scope, int_value, scope_parameters

SCOPE = "tenant_id = :tenant_id AND caller_id = :caller_id"
MODEL_FIELDS = (
    "tenant_id",
    "caller_id",
    "model_id",
    "display_name",
    "capabilities",
    "max_context_tokens",
    "max_output_tokens",
)
ENDPOINT_FIELDS = (
    "tenant_id",
    "caller_id",
    "endpoint_id",
    "model_id",
    "provider_id",
    "provider_model_id",
    "base_url",
    "secret_ref",
    "data_region",
)
REVISION_FIELDS = (
    "tenant_id",
    "caller_id",
    "alias",
    "revision",
    "model_id",
    "candidates",
    "policy",
    "published_at",
)


def columns(fields: tuple[str, ...]) -> str:
    return ", ".join(fields)


INSERT_MODEL = f"""
INSERT INTO model.models ({columns(MODEL_FIELDS)}, created_at) VALUES (
    :tenant_id, :caller_id, :model_id, :display_name, CAST(:capabilities AS jsonb),
    :max_context_tokens, :max_output_tokens, clock_timestamp()
)
"""
MODEL_BY_ID = f"""
SELECT {columns(MODEL_FIELDS)} FROM model.models WHERE {SCOPE} AND model_id = :model_id
"""
MODELS = f"SELECT {columns(MODEL_FIELDS)} FROM model.models WHERE {SCOPE} ORDER BY model_id"
INSERT_ENDPOINT = f"""
INSERT INTO model.model_endpoints ({columns(ENDPOINT_FIELDS)}, created_at) VALUES (
    :tenant_id, :caller_id, :endpoint_id, :model_id, :provider_id, :provider_model_id,
    :base_url, :secret_ref, :data_region, clock_timestamp()
)
"""
ENDPOINT_BY_ID = f"""
SELECT {columns(ENDPOINT_FIELDS)} FROM model.model_endpoints
WHERE {SCOPE} AND endpoint_id = :endpoint_id
"""
ENDPOINTS = f"""
SELECT {columns(ENDPOINT_FIELDS)} FROM model.model_endpoints WHERE {SCOPE} ORDER BY endpoint_id
"""
ALIAS_FIELDS = "tenant_id, caller_id, alias, model_id, current_revision"
ALIAS_BY_ID = f"""
SELECT {ALIAS_FIELDS} FROM model.model_aliases WHERE {SCOPE} AND alias = :alias
"""
ALIASES = f"""
SELECT {ALIAS_FIELDS} FROM model.model_aliases WHERE {SCOPE} ORDER BY alias
"""
ENSURE_ALIAS = """
INSERT INTO model.model_aliases (
    tenant_id, caller_id, alias, model_id, current_revision, created_at, updated_at
) VALUES (
    :tenant_id, :caller_id, :alias, :model_id, 0, clock_timestamp(), clock_timestamp()
)
ON CONFLICT (tenant_id, caller_id, alias) DO UPDATE
    SET updated_at = model.model_aliases.updated_at
RETURNING alias, model_id, current_revision
"""
NEXT_REVISION = f"""
SELECT COALESCE(MAX(revision), 0) + 1 AS next_revision FROM model.route_revisions
WHERE {SCOPE} AND alias = :alias
"""
INSERT_ROUTE_REVISION = f"""
INSERT INTO model.route_revisions ({columns(REVISION_FIELDS)}) VALUES (
    :tenant_id, :caller_id, :alias, :revision, :model_id,
    CAST(:candidates AS jsonb), CAST(:policy AS jsonb), :published_at
)
"""
ROUTE_REVISION_BY_NUMBER = f"""
SELECT {columns(REVISION_FIELDS)} FROM model.route_revisions
WHERE {SCOPE} AND alias = :alias AND revision = :revision
"""
UPDATE_ALIAS = f"""
UPDATE model.model_aliases
SET current_revision = :current_revision, updated_at = clock_timestamp()
WHERE {SCOPE} AND alias = :alias
"""


class AliasModelMismatch(InvalidRequest):
    """alias 已绑定另一个 model_id：并发发布时仓储内的领域规则违反，以 400 返回。"""

    def __init__(self) -> None:
        super().__init__("model alias is already bound to a different model")


class PostgresRegistryRepository:
    def __init__(self, session: AsyncSession, scope: CallerScope) -> None:
        self._session = session
        self._scope = scope

    async def insert_model(self, model: Model) -> None:
        await self._session.execute(text(INSERT_MODEL), model_parameters(self._scope, model))

    async def get_model(self, scope: CallerScope, model_id: str) -> Model | None:
        ensure_scope(self._scope, scope)
        row = await self._one(MODEL_BY_ID, scope, {"model_id": model_id})
        return None if row is None else model_from_row(row)

    async def list_models(self, scope: CallerScope) -> tuple[Model, ...]:
        ensure_scope(self._scope, scope)
        rows = await self._all(MODELS, scope)
        return tuple(model_from_row(row) for row in rows)

    async def insert_endpoint(self, endpoint: ModelEndpoint) -> None:
        await self._session.execute(
            text(INSERT_ENDPOINT), endpoint_parameters(self._scope, endpoint)
        )

    async def get_endpoint(self, scope: CallerScope, endpoint_id: str) -> ModelEndpoint | None:
        ensure_scope(self._scope, scope)
        row = await self._one(ENDPOINT_BY_ID, scope, {"endpoint_id": endpoint_id})
        return None if row is None else endpoint_from_row(row)

    async def list_endpoints(self, scope: CallerScope) -> tuple[ModelEndpoint, ...]:
        ensure_scope(self._scope, scope)
        rows = await self._all(ENDPOINTS, scope)
        return tuple(endpoint_from_row(row) for row in rows)

    async def get_alias(self, scope: CallerScope, alias: str) -> ModelAlias | None:
        ensure_scope(self._scope, scope)
        row = await self._one(ALIAS_BY_ID, scope, {"alias": alias})
        return None if row is None else alias_from_row(row)

    async def list_aliases(self, scope: CallerScope) -> tuple[ModelAlias, ...]:
        ensure_scope(self._scope, scope)
        rows = await self._all(ALIASES, scope)
        return tuple(alias_from_row(row) for row in rows)

    async def get_route_revision(
        self, scope: CallerScope, alias: str, revision: int
    ) -> RouteRevision | None:
        ensure_scope(self._scope, scope)
        row = await self._one(
            ROUTE_REVISION_BY_NUMBER, scope, {"alias": alias, "revision": revision}
        )
        return None if row is None else route_revision_from_row(row)

    async def publish_route(
        self, scope: CallerScope, publication: RoutePublication
    ) -> RouteRevision:
        ensure_scope(self._scope, scope)
        identity = {"alias": publication.alias, "model_id": publication.model_id}
        # ON CONFLICT DO UPDATE 对已存在的 alias 行加锁，并发发布在此串行化。
        alias = (
            (await self._session.execute(text(ENSURE_ALIAS), scope_parameters(scope) | identity))
            .mappings()
            .one()
        )
        if alias_from_row(alias).model_id != publication.model_id:
            raise AliasModelMismatch()
        next_revision = await self._session.scalar(
            text(NEXT_REVISION), scope_parameters(scope) | {"alias": publication.alias}
        )
        revision = RouteRevision(
            alias=publication.alias,
            revision=int_value({"next_revision": next_revision}, "next_revision"),
            model_id=publication.model_id,
            candidates=publication.candidates,
            policy=publication.policy,
            published_at=publication.published_at,
        )
        await self._session.execute(
            text(INSERT_ROUTE_REVISION), route_revision_parameters(scope, revision)
        )
        await self._session.execute(
            text(UPDATE_ALIAS),
            scope_parameters(scope)
            | {"alias": publication.alias, "current_revision": revision.revision},
        )
        return revision

    async def _one(
        self, statement: str, scope: CallerScope, parameters: dict[str, object]
    ) -> dict[str, Any] | None:
        return (
            (await self._session.execute(text(statement), scope_parameters(scope) | parameters))
            .mappings()
            .one_or_none()
        )

    async def _all(self, statement: str, scope: CallerScope) -> list[dict[str, Any]]:
        return list(
            (await self._session.execute(text(statement), scope_parameters(scope))).mappings()
        )
