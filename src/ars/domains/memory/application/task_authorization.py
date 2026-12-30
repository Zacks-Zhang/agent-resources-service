"""Fail-closed authorization revalidation for accepted memory tasks."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from ars.contracts.identity import (
    actor_context_digest,
    effective_authorization_context_digest,
    task_owner_identity_digest,
)
from ars.domains.memory.domain.errors import (
    TaskAuthorizationDenied,
    TaskAuthorizationUnavailable,
)
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.task_authorization import TaskAuthorizationBinding
from ars.domains.memory.domain.tasks import MemoryTask
from ars.kernel.identity import ActorContext, ActorSource, AuthenticatedCaller, TaskOwnerIdentity
from ars.kernel.identity._validation import ensure_digest, scope_set_digest
from ars.kernel.identity.fence import (
    CONTRACT_SCHEMA_VERSION,
    FenceDecision,
    FenceRejected,
    FenceRequirement,
    FenceSnapshot,
)
from ars.kernel.identity.gate_ports import IdentityFencePort

# fmt: off
TASK_EXECUTION_POLICY_REVISION = "memory-task-execution-v1"

@runtime_checkable
class TaskAuthorizationPrincipal(Protocol):
    @property
    def actor(self) -> ActorContext: ...
    @property
    def authenticated_caller(self) -> AuthenticatedCaller: ...
    @property
    def effective_scopes(self) -> tuple[str, ...]: ...
    @property
    def owner_identity(self) -> TaskOwnerIdentity: ...
    @property
    def owner_digest(self) -> str: ...
    @property
    def authz_context_hash(self) -> str: ...

@dataclass(frozen=True, slots=True)
class TaskAuthorizationContext:
    caller: AuthenticatedCaller
    actor_context: ActorContext
    effective_scopes: tuple[str, ...]
    owner_identity: TaskOwnerIdentity
    owner_digest: str
    authz_context_hash: str

    @classmethod
    def from_principal(cls, p: TaskAuthorizationPrincipal) -> TaskAuthorizationContext:
        return cls(p.authenticated_caller, p.actor, tuple(p.effective_scopes), p.owner_identity,
                   p.owner_digest, p.authz_context_hash)

@runtime_checkable
class TaskAuthorizer(Protocol):
    async def authorize(self, *, task: MemoryTask, binding: TaskAuthorizationBinding,
                        context: TaskAuthorizationContext | None, now: datetime) -> None:
        ...

_Runtime = tuple[TaskAuthorizer | None, dict[UUID, TaskAuthorizationContext]]
_Context = TaskAuthorizationContext | None

@runtime_checkable
class TaskAuthorizationDependency(Protocol):
    def resolve_task_authorization(self) -> _Runtime:
        ...
    def resolve_context(self, task_id: UUID, binding: TaskAuthorizationBinding) -> _Context:
        ...

def validate_task_binding(*, task: MemoryTask, binding: TaskAuthorizationBinding,
                          context: TaskAuthorizationContext, now: datetime) -> None:
    try:
        c, caller = context, context.caller
        actor_map = c.actor_context.to_mapping()
        scopes = scope_set_digest(c.effective_scopes)
        actor_until = c.actor_context.actor_context_not_after
        owner_ok = (c.owner_identity.tenant_id == caller.tenant_id
                    and c.owner_identity.caller_id == caller.caller_id
                    and c.owner_identity.authenticated_client_id == caller.client_id
                    and c.owner_identity.actor_source is c.actor_context.source)
        actor_ok = (c.actor_context.source is ActorSource.CALLER_ONLY
                    or c.actor_context.assertion_scope_digest == scopes)
        valid = (owner_ok and actor_ok and caller.not_after > now
                 and (actor_until is None or actor_until > now)
                 and c.owner_identity.effective_scope_digest == scopes
                 and binding.caller == CallerScope(caller.tenant_id, caller.caller_id)
                 and binding.task_id == task.task_id and binding.space_id == task.space_id
                 and binding.owner_digest == task.owner_digest == c.owner_digest
                 and binding.owner_digest
                 == task_owner_identity_digest(c.owner_identity.to_mapping())
                 and binding.actor_context_digest == actor_context_digest(actor_map)
                 and binding.authz_context_hash == task.authz_context_hash == c.authz_context_hash
                 == effective_authorization_context_digest(
                     actor_map, caller.credential_generation_digest)
                 and binding.credential_generation_digest == caller.credential_generation_digest
                 and binding.credential_not_after == caller.not_after)
    except Exception:
        raise TaskAuthorizationDenied() from None
    if not valid:
        raise TaskAuthorizationDenied()

class KernelTaskAuthorizer:
    def __init__(self, identity_fence: IdentityFencePort, *,
                 policy_revision: str = TASK_EXECUTION_POLICY_REVISION) -> None:
        self._identity_fence, self._policy_revision = identity_fence, policy_revision

    async def authorize(self, *, task: MemoryTask, binding: TaskAuthorizationBinding,
                        context: TaskAuthorizationContext | None, now: datetime) -> None:
        if not isinstance(context, TaskAuthorizationContext):
            raise TaskAuthorizationUnavailable()
        validate_task_binding(task=task, binding=binding, context=context, now=now)
        req = FenceRequirement(context.caller, context.actor_context, context.effective_scopes,
                               self._policy_revision, now)
        try:
            initial = _validate_decision(await self._identity_fence.get_current(req, now=now), req)
            decision = await self._identity_fence.fresh_second_read(req, initial, now=now)
        except FenceRejected:
            raise TaskAuthorizationDenied() from None
        except Exception:
            raise TaskAuthorizationUnavailable() from None
        _validate_decision(decision, req, minimum_epoch=initial.snapshot.fence_epoch)

def _validate_decision(decision: object, req: FenceRequirement, *,
                       minimum_epoch: int = 1) -> FenceDecision:
    if (not isinstance(decision, FenceDecision)
            or not isinstance(decision.snapshot, FenceSnapshot)):
        raise TaskAuthorizationUnavailable()
    s, c = decision.snapshot, req.caller
    try:
        ensure_digest(s.snapshot_digest, "snapshot_digest")
    except (TypeError, ValueError):
        raise TaskAuthorizationUnavailable() from None
    facts = s.required_facts
    if (s.tenant_id != c.tenant_id or s.caller_id != c.caller_id or s.client_id != c.client_id
            or s.contract_schema_version != CONTRACT_SCHEMA_VERSION
            or not isinstance(facts, tuple) or not facts
            or any(not isinstance(x, str) or not x or x.strip() != x or "\x00" in x
                   for x in facts)
            or not isinstance(s.payload, Mapping)
            or not isinstance(s.fence_updated_at, datetime)
            or s.fence_updated_at.tzinfo is None or s.fence_updated_at.utcoffset() is None
            or isinstance(s.fence_epoch, bool) or not isinstance(s.fence_epoch, int)
            or s.fence_epoch <= 0 or s.fence_epoch < minimum_epoch):
        raise TaskAuthorizationUnavailable()
    return decision
# fmt: on
