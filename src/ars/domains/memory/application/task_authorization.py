"""Fail-closed authorization revalidation for accepted memory tasks."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from ars.contracts import identity as ids
from ars.domains.memory.domain import errors as err
from ars.domains.memory.domain import task_authorization as bind
from ars.domains.memory.domain.tasks import MemoryTask
from ars.kernel.identity import ActorContext, ActorSource, AuthenticatedCaller, TaskOwnerIdentity
from ars.kernel.identity import fence as kf
from ars.kernel.identity._validation import ensure_digest, scope_set_digest
from ars.kernel.identity.gate_ports import IdentityFencePort

# fmt: off
TASK_EXECUTION_POLICY_REVISION = "memory-task-execution-v1"
@runtime_checkable
class TaskAuthorizationPrincipal(bind.TaskAuthorizationSubject, Protocol):
    @property
    def effective_scopes(self) -> tuple[str, ...]: ...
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
    async def authorize(self, *, task: MemoryTask, binding: bind.TaskAuthorizationBinding,
                        context: TaskAuthorizationContext | None, now: datetime) -> None:
        ...
_Runtime = tuple[TaskAuthorizer | None, dict[UUID, TaskAuthorizationContext]]
_C = TaskAuthorizationContext | None
@runtime_checkable
class TaskAuthorizationDependency(Protocol):
    def resolve_task_authorization(self) -> _Runtime: ...
    def resolve_context(self, task_id: UUID, binding: bind.TaskAuthorizationBinding) -> _C: ...
def validate_task_binding(*, task: MemoryTask, binding: bind.TaskAuthorizationBinding,
                          context: TaskAuthorizationContext, now: datetime | None = None) -> None:
    try:
        c, o, a, caller = context, context.owner_identity, context.actor_context, context.caller
        source, actor_map = ActorSource(a.source), a.to_mapping()
        scopes = scope_set_digest(c.effective_scopes)
        effective, allowed = set(c.effective_scopes), set(caller.scopes)
        scope_ok = (a.assertion_scope_digest is None and effective == allowed
                    if source is ActorSource.CALLER_ONLY
                    else a.assertion_scope_digest == scopes and effective <= allowed)
        owner = replace(o, tenant_id=caller.tenant_id, caller_id=caller.caller_id,
            actor_source=source, actor_issuer=a.actor_issuer, actor_subject=a.actor_subject,
            authenticated_client_id=a.authenticated_client_id, end_user=a.end_user,
            agent=a.agent, session=a.session, delegation_chain=a.delegation_chain,
            effective_scope_digest=scopes)
        digest = ids.task_owner_identity_digest(owner.to_mapping())
        authz = ids.effective_authorization_context_digest(actor_map,
                                                       caller.credential_generation_digest)
        valid = (a.source is source and a.authenticated_client_id == caller.client_id
                 and o.actor_source is source and o == owner and scope_ok
                 and digest == binding.owner_digest == task.owner_digest == c.owner_digest
                 and binding.caller.key == task.caller.key == (caller.tenant_id, caller.caller_id)
                 and (binding.space_id, binding.task_id) == (task.space_id, task.task_id)
                 and binding.authz_context_hash == task.authz_context_hash
                 and c.authz_context_hash == authz and (now is None or (
                     caller.not_after > now and now < binding.credential_not_after
                     and (a.actor_context_not_after is None or a.actor_context_not_after > now))))
    except Exception:
        raise err.TaskAuthorizationDenied() from None
    if not valid:
        raise err.TaskAuthorizationDenied()
class KernelTaskAuthorizer:
    def __init__(self, identity_fence: IdentityFencePort, *,
                 policy_revision: str = TASK_EXECUTION_POLICY_REVISION) -> None:
        self._identity_fence, self._policy_revision = identity_fence, policy_revision
    async def authorize(self, *, task: MemoryTask, binding: bind.TaskAuthorizationBinding,
                        context: TaskAuthorizationContext | None, now: datetime) -> None:
        if not isinstance(context, TaskAuthorizationContext):
            raise err.TaskAuthorizationUnavailable()
        validate_task_binding(task=task, binding=binding, context=context, now=now)
        req = kf.FenceRequirement(context.caller, context.actor_context, context.effective_scopes,
                               self._policy_revision, now)
        try:
            initial = _validate_decision(await self._identity_fence.get_current(req, now=now), req)
            decision = await self._identity_fence.fresh_second_read(req, initial, now=now)
        except kf.FenceRejected:
            raise err.TaskAuthorizationDenied() from None
        except Exception:
            raise err.TaskAuthorizationUnavailable() from None
        _validate_decision(decision, req, minimum_epoch=initial.snapshot.fence_epoch)
def _validate_decision(d: object, req: kf.FenceRequirement, *,
                       minimum_epoch: int = 1) -> kf.FenceDecision:
    if not isinstance(d, kf.FenceDecision) or not isinstance(d.snapshot, kf.FenceSnapshot):
        raise err.TaskAuthorizationUnavailable()
    s, c = d.snapshot, req.caller
    try:
        ensure_digest(s.snapshot_digest, "snapshot_digest")
    except (TypeError, ValueError):
        raise err.TaskAuthorizationUnavailable() from None
    facts = s.required_facts
    if (s.tenant_id != c.tenant_id or s.caller_id != c.caller_id or s.client_id != c.client_id
            or s.contract_schema_version != kf.CONTRACT_SCHEMA_VERSION
            or not isinstance(facts, tuple) or not facts
            or any(not isinstance(x, str) or not x or x.strip() != x or "\x00" in x
                   for x in facts)
            or not isinstance(s.payload, Mapping) or not isinstance(s.fence_updated_at, datetime)
            or s.fence_updated_at.tzinfo is None or s.fence_updated_at.utcoffset() is None
            or type(s.fence_epoch) is not int or s.fence_epoch <= 0
            or s.fence_epoch < minimum_epoch):
        raise err.TaskAuthorizationUnavailable()
    return d
# fmt: on
