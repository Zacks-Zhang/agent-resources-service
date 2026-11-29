"""Immutable Task authorization records, ports, and public gate errors."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

from ._validation import aware_utc, ensure_digest, nonempty, positive_integer, string_tuple
from .fence import FenceDecision, FenceRequirement

__all__ = [
    "AuthenticationRequired",
    "IdentityFencePort",
    "TaskAuthorizationDecision",
    "TaskAuthorizationNotFound",
    "TaskAuthorizationPort",
    "TaskAuthorizationQuery",
    "TaskAuthorizationRecord",
    "TaskAuthorizationUnavailable",
    "TaskEntryError",
    "TaskEntryRequest",
]


class TaskEntryError(Exception):
    code = "task_entry_denied"
    message = "task entry denied"
    status_code = 403

    def __init__(self) -> None:
        super().__init__(self.message)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"


class AuthenticationRequired(TaskEntryError):
    code = "authentication_required"
    message = "authentication required"
    status_code = 401


class TaskAuthorizationUnavailable(TaskEntryError):
    code = "task_authorization_unavailable"
    message = "task authorization unavailable"
    status_code = 503


class TaskAuthorizationNotFound(TaskEntryError):
    code = "task_not_found"
    message = "task not found"
    status_code = 404


@dataclass(frozen=True, slots=True)
class TaskEntryRequest:
    """Server-resolved Task coordinates; request-body hints are never accepted here."""

    action: str
    resource: str
    effective_scopes: tuple[str, ...]
    expected_policy_revision: str
    domain: str
    provider_config_id: str
    provider_revision: str
    task_id: str | None

    def __post_init__(self) -> None:
        for value, name in (
            (self.action, "action"),
            (self.resource, "resource"),
            (self.expected_policy_revision, "expected_policy_revision"),
            (self.domain, "domain"),
            (self.provider_config_id, "provider_config_id"),
            (self.provider_revision, "provider_revision"),
        ):
            nonempty(value, name)
        if self.task_id is not None:
            nonempty(self.task_id, "task_id")
        object.__setattr__(
            self,
            "effective_scopes",
            string_tuple(self.effective_scopes, "effective_scopes"),
        )


@dataclass(frozen=True, slots=True)
class TaskAuthorizationQuery:
    tenant_id: str
    caller_id: str
    workspace_id: str
    task_id: str
    domain: str
    provider_config_id: str
    provider_revision: str
    owner_digest: str
    effective_scope_digest: str

    def __post_init__(self) -> None:
        for value, name in (
            (self.tenant_id, "tenant_id"),
            (self.caller_id, "caller_id"),
            (self.workspace_id, "workspace_id"),
            (self.task_id, "task_id"),
            (self.domain, "domain"),
            (self.provider_config_id, "provider_config_id"),
            (self.provider_revision, "provider_revision"),
        ):
            nonempty(value, name)
        ensure_digest(self.owner_digest, "owner_digest")
        ensure_digest(self.effective_scope_digest, "effective_scope_digest")


@dataclass(frozen=True, slots=True)
class TaskAuthorizationRecord:
    tenant_id: str
    caller_id: str
    workspace_id: str
    domain: str
    provider_config_id: str
    provider_revision: str
    owner_digest: str
    effective_scope_digest: str
    not_after: datetime
    revision: int

    def __post_init__(self) -> None:
        for value, name in (
            (self.tenant_id, "tenant_id"),
            (self.caller_id, "caller_id"),
            (self.workspace_id, "workspace_id"),
            (self.domain, "domain"),
            (self.provider_config_id, "provider_config_id"),
            (self.provider_revision, "provider_revision"),
        ):
            nonempty(value, name)
        ensure_digest(self.owner_digest, "owner_digest")
        ensure_digest(self.effective_scope_digest, "effective_scope_digest")
        object.__setattr__(self, "not_after", aware_utc(self.not_after, "not_after"))
        object.__setattr__(
            self,
            "revision",
            positive_integer(self.revision, "revision", allow_zero=False),
        )


@dataclass(frozen=True, slots=True)
class TaskAuthorizationDecision:
    previous_fence: FenceDecision
    owner_digest: str
    task_revision: int | None
    request: TaskEntryRequest
    _requirement: FenceRequirement = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        ensure_digest(self.owner_digest, "owner_digest")
        if self.task_revision is not None:
            object.__setattr__(
                self,
                "task_revision",
                positive_integer(self.task_revision, "task_revision", allow_zero=False),
            )


@runtime_checkable
class TaskAuthorizationPort(Protocol):
    async def lookup(self, query: TaskAuthorizationQuery) -> TaskAuthorizationRecord | None: ...


@runtime_checkable
class IdentityFencePort(Protocol):
    async def get_current(
        self, requirement: FenceRequirement, *, now: datetime | None = None
    ) -> FenceDecision: ...

    async def fresh_second_read(
        self,
        requirement: FenceRequirement,
        previous: FenceDecision,
        *,
        now: datetime | None = None,
    ) -> FenceDecision: ...
