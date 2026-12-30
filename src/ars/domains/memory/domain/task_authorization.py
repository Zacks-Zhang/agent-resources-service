"""Immutable task authorization bindings and canonical digest validation."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol, Self, cast
from uuid import UUID

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.identity import (
    actor_context_digest,
    effective_authorization_context_digest,
    task_owner_identity_digest,
)
from ars.domains.memory.domain._validation import (
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    require_instance,
)
from ars.domains.memory.domain.scope import CallerScope
from ars.kernel.identity import ActorContext, AuthenticatedCaller, TaskOwnerIdentity

BINDING_SCHEMA_VERSION = 1
_BINDING_DOMAIN = b"memory-task-authorization-binding/v1"
# fmt: off
_BINDING_FIELDS = (
    "binding_schema_version", "tenant_id", "caller_id", "space_id", "task_id",
    "owner_digest", "actor_context_digest", "authz_context_hash",
    "credential_generation_digest", "credential_not_after", "created_at",
)
# fmt: on


class TaskAuthorizationBindingError(ValueError):
    """Stable task-authorization binding failure without credential material."""


class TaskAuthorizationBindingInvalid(TaskAuthorizationBindingError):
    """Binding input violates the strict allowlist or digest contract."""


class TaskAuthorizationBindingMissing(TaskAuthorizationBindingError):
    """Execution cannot proceed without a task authorization binding."""


class TaskAuthorizationBindingCorrupt(TaskAuthorizationBindingError):
    """Stored binding fails canonical digest verification."""


class TaskAuthorizationSubject(Protocol):
    @property
    def caller(self) -> CallerScope: ...

    @property
    def actor(self) -> ActorContext: ...

    @property
    def authenticated_caller(self) -> AuthenticatedCaller: ...

    @property
    def owner_identity(self) -> TaskOwnerIdentity: ...

    @property
    def authz_context_hash(self) -> str: ...

    @property
    def owner_digest(self) -> str: ...


@dataclass(frozen=True, slots=True)
class TaskAuthorizationBinding:
    caller: CallerScope
    space_id: str
    task_id: UUID
    owner_digest: str
    actor_context_digest: str
    authz_context_hash: str
    credential_generation_digest: str
    credential_not_after: datetime
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.task_id, UUID, "task_id")
        for value, name in (
            (self.owner_digest, "owner_digest"),
            (self.actor_context_digest, "actor_context_digest"),
            (self.authz_context_hash, "authz_context_hash"),
            (self.credential_generation_digest, "credential_generation_digest"),
        ):
            ensure_digest(value, name)
        ensure_aware(self.credential_not_after, "credential_not_after")
        ensure_aware(self.created_at, "created_at")

    @property
    def binding_digest(self) -> str:
        digest = hashlib.sha256(_BINDING_DOMAIN + canonical_bytes(self.to_mapping())).hexdigest()
        return f"sha256:{digest}"

    def to_mapping(self) -> dict[str, object]:
        return {
            "binding_schema_version": BINDING_SCHEMA_VERSION,
            "tenant_id": self.caller.tenant_id,
            "caller_id": self.caller.caller_id,
            "space_id": self.space_id,
            "task_id": str(self.task_id),
            "owner_digest": self.owner_digest,
            "actor_context_digest": self.actor_context_digest,
            "authz_context_hash": self.authz_context_hash,
            "credential_generation_digest": self.credential_generation_digest,
            "credential_not_after": _timestamp(self.credential_not_after),
            "created_at": _timestamp(self.created_at),
        }

    @classmethod
    def issue(
        cls,
        *,
        subject: TaskAuthorizationSubject,
        space_id: str,
        task_id: UUID,
        created_at: datetime,
    ) -> Self:
        owner = task_owner_identity_digest(subject.owner_identity.to_mapping())
        actor_mapping = subject.actor.to_mapping()
        actor_digest = actor_context_digest(actor_mapping)
        effective = effective_authorization_context_digest(
            actor_mapping, subject.authenticated_caller.credential_generation_digest
        )
        if (
            subject.authenticated_caller.tenant_id != subject.caller.tenant_id
            or subject.authenticated_caller.caller_id != subject.caller.caller_id
            or owner != subject.owner_digest
            or effective != subject.authz_context_hash
        ):
            raise TaskAuthorizationBindingInvalid(
                "task authorization binding digests do not match authenticated context"
            )
        return cls(
            caller=subject.caller,
            space_id=space_id,
            task_id=task_id,
            owner_digest=owner,
            actor_context_digest=actor_digest,
            authz_context_hash=effective,
            credential_generation_digest=subject.authenticated_caller.credential_generation_digest,
            credential_not_after=subject.authenticated_caller.not_after,
            created_at=created_at,
        )

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, object], *, created_at: datetime | None = None
    ) -> Self:
        if not isinstance(value, Mapping) or set(value) != set(_BINDING_FIELDS):
            raise TaskAuthorizationBindingInvalid(
                "task authorization binding fields do not match allowlist"
            )
        try:
            version = value["binding_schema_version"]
            if type(version) is not int or version != BINDING_SCHEMA_VERSION:
                raise ValueError("unsupported binding schema version")
            credential_not_after = _parse_timestamp(value["credential_not_after"])
            parsed_created = _parse_timestamp(value["created_at"])
            if created_at is not None and created_at != parsed_created:
                raise ValueError("created_at does not match canonical binding")
            return cls(
                caller=CallerScope(cast(str, value["tenant_id"]), cast(str, value["caller_id"])),
                space_id=cast(str, value["space_id"]),
                task_id=UUID(cast(str, value["task_id"])),
                owner_digest=cast(str, value["owner_digest"]),
                actor_context_digest=cast(str, value["actor_context_digest"]),
                authz_context_hash=cast(str, value["authz_context_hash"]),
                credential_generation_digest=cast(str, value["credential_generation_digest"]),
                credential_not_after=credential_not_after,
                created_at=parsed_created,
            )
        except (AttributeError, OverflowError, TypeError, ValueError) as error:
            raise TaskAuthorizationBindingInvalid(
                "task authorization binding is malformed"
            ) from error


def _parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a canonical UTC Z string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if _timestamp(parsed) != value:
        raise ValueError("timestamp must be canonical UTC Z")
    return parsed


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


__all__ = [
    "BINDING_SCHEMA_VERSION",
    "TaskAuthorizationBinding",
    "TaskAuthorizationBindingCorrupt",
    "TaskAuthorizationBindingError",
    "TaskAuthorizationBindingInvalid",
    "TaskAuthorizationBindingMissing",
    "TaskAuthorizationSubject",
]
