"""PostgreSQL adapter for immutable task authorization bindings."""

# fmt: off
from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.task_authorization import (
    BINDING_SCHEMA_VERSION,
    TaskAuthorizationBinding,
    TaskAuthorizationBindingCorrupt,
    TaskAuthorizationBindingMissing,
)

from ._session import datetime_value, int_value, scope_parameters, text_value, uuid_value
from ._task_authorization_sql import INSERT_BINDING, REQUIRE_EXECUTION_BINDING, SELECT_BINDING
from .tasks import PostgresTaskRepository


class PostgresTaskAuthorizationRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, binding: TaskAuthorizationBinding) -> None:
        await self._session.execute(text(INSERT_BINDING), _parameters(binding))

    async def get(self, scope: CallerScope, task_id: UUID) -> TaskAuthorizationBinding | None:
        result = await self._session.execute(
            text(SELECT_BINDING), scope_parameters(scope) | {"task_id": task_id})
        row = result.mappings().one_or_none()
        return None if row is None else _binding_from_row(row)

    async def require(self, scope: CallerScope, task_id: UUID) -> TaskAuthorizationBinding:
        binding = await self.get(scope, task_id)
        if binding is None:
            raise TaskAuthorizationBindingMissing("task authorization binding is missing")
        return binding

    async def require_for_execution(
        self, scope: CallerScope, task_id: UUID) -> TaskAuthorizationBinding | None:
        result = await self._session.execute(
            text(REQUIRE_EXECUTION_BINDING), scope_parameters(scope) | {"task_id": task_id})
        row = result.mappings().one_or_none()
        if row is None:
            return None
        if row["binding_digest"] is None:
            raise TaskAuthorizationBindingMissing("task authorization binding is missing")
        return _binding_from_row(row)


class AuthorizedTaskRepository(PostgresTaskRepository):
    def __init__(self, session: AsyncSession, authorizations: Any) -> None:
        super().__init__(session)
        self._authorizations = authorizations

    async def claim(self, scope: CallerScope, task_id: UUID, **kwargs: Any) -> Any:
        if await self._authorizations.require_for_execution(scope, task_id) is None:
            return None
        return await super().claim(scope, task_id, **kwargs)

    async def claim_reconciliation(self, scope: CallerScope, task_id: UUID, **kwargs: Any) -> Any:
        if await self._authorizations.require_for_execution(scope, task_id) is None:
            return None
        return await super().claim_reconciliation(scope, task_id, **kwargs)

    async def renew(self, scope: CallerScope, task: Any, **kwargs: Any) -> Any:
        await self._authorizations.require_for_execution(scope, task.task_id)
        return await super().renew(scope, task, **kwargs)


def _parameters(binding: TaskAuthorizationBinding) -> dict[str, object]:
    return scope_parameters(binding.caller) | {
        "space_id": binding.space_id, "task_id": binding.task_id,
        "binding_schema_version": BINDING_SCHEMA_VERSION, "owner_digest": binding.owner_digest,
        "actor_context_digest": binding.actor_context_digest,
        "authz_context_hash": binding.authz_context_hash,
        "credential_generation_digest": binding.credential_generation_digest,
        "credential_not_after": binding.credential_not_after,
        "binding_digest": binding.binding_digest, "created_at": binding.created_at}


def _binding_from_row(row: Mapping[str, Any]) -> TaskAuthorizationBinding:
    binding = TaskAuthorizationBinding(
        CallerScope(text_value(row, "tenant_id"), text_value(row, "caller_id")),
        text_value(row, "space_id"), uuid_value(row, "task_id"),
        text_value(row, "owner_digest"), text_value(row, "actor_context_digest"),
        text_value(row, "authz_context_hash"),
        text_value(row, "credential_generation_digest"),
        datetime_value(row, "credential_not_after"), datetime_value(row, "created_at"))
    if (int_value(row, "binding_schema_version") != BINDING_SCHEMA_VERSION
            or binding.binding_digest != text_value(row, "binding_digest")):
        raise TaskAuthorizationBindingCorrupt(
            "task authorization binding failed integrity verification")
    return binding
# fmt: on
