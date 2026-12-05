"""进程内仓储：注册表、调用、幂等与 outbox，与 PostgreSQL 实现共享同一契约测试。"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING
from uuid import UUID

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.model.domain.errors import InvocationStateError
from ars.domains.model.domain.models import (
    IdempotencyState,
    InvocationStatus,
    Model,
    ModelAlias,
    ModelEndpoint,
    ModelInvocation,
    RouteRevision,
    StoredResponse,
)
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import RoutePublication
from ars.kernel.events.models import EventDraft

from ._memory_keys import _event_key, _integrity, _scope_key
from ._session import ensure_scope
from .events import ensure_model_event
from .idempotency import IdempotencyStateError, replayable_headers
from .registry_repository import AliasModelMismatch

if TYPE_CHECKING:
    from ._memory import InMemoryModelSession


class InMemoryRegistryRepository:
    def __init__(self, session: InMemoryModelSession) -> None:
        self._tx = session

    async def insert_model(self, model: Model) -> None:
        key = _scope_key(self._tx.scope, model.model_id)
        if key in self._tx.view("models"):
            raise _integrity(self._tx, "models")
        self._tx.put_new("models", key, model)

    async def get_model(self, scope: CallerScope, model_id: str) -> Model | None:
        ensure_scope(self._tx.scope, scope)
        return self._tx.view("models").get(_scope_key(scope, model_id))

    async def list_models(self, scope: CallerScope) -> tuple[Model, ...]:
        ensure_scope(self._tx.scope, scope)
        prefix = scope.key
        return tuple(
            sorted(
                (model for key, model in self._tx.view("models").items() if key[:2] == prefix),
                key=lambda item: item.model_id,
            )
        )

    async def insert_endpoint(self, endpoint: ModelEndpoint) -> None:
        key = _scope_key(self._tx.scope, endpoint.endpoint_id)
        if key in self._tx.view("endpoints"):
            raise _integrity(self._tx, "model_endpoints")
        if _scope_key(self._tx.scope, endpoint.model_id) not in self._tx.view("models"):
            raise _integrity(self._tx, "model_endpoints")
        self._tx.put_new("endpoints", key, endpoint)

    async def get_endpoint(self, scope: CallerScope, endpoint_id: str) -> ModelEndpoint | None:
        ensure_scope(self._tx.scope, scope)
        return self._tx.view("endpoints").get(_scope_key(scope, endpoint_id))

    async def list_endpoints(self, scope: CallerScope) -> tuple[ModelEndpoint, ...]:
        ensure_scope(self._tx.scope, scope)
        prefix = scope.key
        return tuple(
            sorted(
                (item for key, item in self._tx.view("endpoints").items() if key[:2] == prefix),
                key=lambda item: item.endpoint_id,
            )
        )

    async def get_alias(self, scope: CallerScope, alias: str) -> ModelAlias | None:
        ensure_scope(self._tx.scope, scope)
        return self._tx.view("aliases").get(_scope_key(scope, alias))

    async def list_aliases(self, scope: CallerScope) -> tuple[ModelAlias, ...]:
        ensure_scope(self._tx.scope, scope)
        prefix = scope.key
        return tuple(
            sorted(
                (item for key, item in self._tx.view("aliases").items() if key[:2] == prefix),
                key=lambda item: item.alias,
            )
        )

    async def get_route_revision(
        self, scope: CallerScope, alias: str, revision: int
    ) -> RouteRevision | None:
        ensure_scope(self._tx.scope, scope)
        return self._tx.view("revisions").get(_scope_key(scope, alias, str(revision)))

    async def publish_route(
        self, scope: CallerScope, publication: RoutePublication
    ) -> RouteRevision:
        ensure_scope(self._tx.scope, scope)
        alias_key = _scope_key(scope, publication.alias)
        await self._tx.lock_alias(alias_key)
        if _scope_key(scope, publication.model_id) not in self._tx.view("models"):
            raise _integrity(self._tx, "model_aliases")
        aliases = self._tx.view("aliases")
        existing = aliases.get(alias_key)
        if existing is None:
            self._tx.put_new(
                "aliases",
                alias_key,
                ModelAlias(
                    alias=publication.alias, model_id=publication.model_id, current_revision=0
                ),
            )
        elif existing.model_id != publication.model_id:
            raise AliasModelMismatch()
        next_revision = 1 + max(
            (int(key[3]) for key in self._tx.view("revisions") if key[:3] == alias_key),
            default=0,
        )
        revision = RouteRevision(
            alias=publication.alias,
            revision=next_revision,
            model_id=publication.model_id,
            candidates=publication.candidates,
            policy=publication.policy,
            published_at=publication.published_at,
        )
        self._tx.put_new("revisions", (*alias_key, str(next_revision)), revision)
        self._tx.put(
            "aliases",
            alias_key,
            ModelAlias(
                alias=publication.alias,
                model_id=publication.model_id,
                current_revision=next_revision,
            ),
        )
        return revision


class InMemoryInvocationRepository:
    def __init__(self, session: InMemoryModelSession) -> None:
        self._tx = session

    async def insert(self, invocation: ModelInvocation) -> None:
        if invocation.status is not InvocationStatus.PREPARED:
            raise ValueError("only prepared invocations can be inserted")
        key = _scope_key(self._tx.scope, str(invocation.invocation_id))
        if key in self._tx.view("invocations"):
            raise _integrity(self._tx, "model_invocations")
        self._tx.put_new("invocations", key, invocation)

    async def get(self, scope: CallerScope, invocation_id: UUID) -> ModelInvocation | None:
        ensure_scope(self._tx.scope, scope)
        return self._tx.view("invocations").get(_scope_key(scope, str(invocation_id)))

    async def complete(self, invocation: ModelInvocation) -> None:
        if invocation.status is InvocationStatus.PREPARED:
            raise ValueError("a prepared invocation cannot complete itself")
        key = _scope_key(self._tx.scope, str(invocation.invocation_id))
        current = self._tx.view("invocations").get(key)
        if current is None or current.status is not InvocationStatus.PREPARED:
            raise InvocationStateError()
        self._tx.put("invocations", key, invocation)


class InMemoryIdempotencyStore:
    def __init__(self, session: InMemoryModelSession) -> None:
        self._tx = session

    async def lock(
        self, scope: CallerScope, *, operation: str, idempotency_key: str, principal_digest: str
    ) -> None:
        ensure_scope(self._tx.scope, scope)
        await self._tx.lock(_material(scope, operation, idempotency_key, principal_digest))

    async def get(
        self, scope: CallerScope, *, operation: str, idempotency_key: str, principal_digest: str
    ) -> StoredResponse | None:
        ensure_scope(self._tx.scope, scope)
        key = _scope_key(scope, operation, principal_digest, idempotency_key)
        record = self._tx.view("idempotency").get(key)
        if record is None:
            return None
        if record.expires_at <= self._tx.now():
            self._tx.delete("idempotency", key)
            return None
        return record

    async def put(self, scope: CallerScope, record: StoredResponse) -> None:
        ensure_scope(self._tx.scope, scope)
        key = _scope_key(scope, record.operation, record.principal_digest, record.idempotency_key)
        existing = self._tx.view("idempotency").get(key)
        if record.state is IdempotencyState.IN_PROGRESS:
            if existing is not None:
                raise _integrity(self._tx, "model_idempotency")
            self._tx.put_new("idempotency", key, record)
            return
        if (
            existing is None
            or existing.state is not IdempotencyState.IN_PROGRESS
            or existing.request_hash != record.request_hash
        ):
            raise IdempotencyStateError(
                "completed idempotency record has no in-progress row to complete"
            )
        self._tx.put(
            "idempotency",
            key,
            replace(record, response_headers=replayable_headers(record.response_headers)),
        )


class InMemoryEventOutbox:
    def __init__(self, session: InMemoryModelSession) -> None:
        self._tx = session

    async def append(self, draft: EventDraft) -> int:
        ensure_model_event(draft, self._tx.scope)
        seq = self._tx.next_seq(_event_key(draft))
        self._tx.queue_event(draft, seq)
        return seq


def _material(
    scope: CallerScope, operation: str, idempotency_key: str, principal_digest: str
) -> str:
    return canonical_bytes(
        {
            "tenant_id": scope.tenant_id,
            "caller_id": scope.caller_id,
            "operation": operation,
            "idempotency_key": idempotency_key,
            "principal_digest": principal_digest,
        }
    ).decode()
