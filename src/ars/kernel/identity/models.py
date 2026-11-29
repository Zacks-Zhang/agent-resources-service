"""Immutable identity models and the contract-backed digest boundary."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import ClassVar

from ars.contracts.identity import (
    actor_context_digest,
    actor_verification_evidence_digest,
    effective_authorization_context_digest,
    task_owner_identity_digest,
)

from ._validation import ensure_digest, nonempty, scope_set_digest, timestamp
from .primitives import (
    HINT_OMITTED,
    ActorHints,
    Agent,
    AuthenticatedCaller,
    CallerActorClaims,
    DelegationEntry,
    EndUser,
    OmittedHint,
    SessionIdentity,
)

__all__ = [
    "HINT_OMITTED",
    "ActorContext",
    "ActorHints",
    "ActorSource",
    "ActorVerificationEvidence",
    "Agent",
    "AuthenticatedCaller",
    "CallerActorClaims",
    "DelegationEntry",
    "EndUser",
    "OmittedHint",
    "SessionIdentity",
    "TaskOwnerIdentity",
    "VerifiedActor",
]


class ActorSource(StrEnum):
    ARS_DELEGATION_TOKEN = "ARS_DELEGATION_TOKEN"
    CALLER_ASSERTION = "CALLER_ASSERTION"
    SERVER_SESSION = "SERVER_SESSION"
    CALLER_ONLY = "CALLER_ONLY"


@dataclass(frozen=True, slots=True)
class ActorContext(Mapping[str, object]):
    source: ActorSource
    actor_issuer: str | None
    actor_subject: str | None
    authenticated_client_id: str
    end_user: EndUser | None
    agent: Agent | None
    session: SessionIdentity | None
    delegation_chain: tuple[DelegationEntry, ...]
    assertion_audience: str | None
    assertion_key_id: str | None
    assertion_key_fingerprint: str | None
    assertion_scope_digest: str | None
    actor_context_not_after: datetime | None

    _FIELDS: ClassVar[tuple[str, ...]] = (
        "actor_context_schema_version",
        "source",
        "actor_issuer",
        "actor_subject",
        "authenticated_client_id",
        "end_user",
        "agent",
        "session",
        "delegation_chain",
        "assertion_audience",
        "assertion_key_id",
        "assertion_key_fingerprint",
        "assertion_scope_digest",
        "actor_context_not_after",
    )

    def to_mapping(self) -> dict[str, object]:
        return {
            "actor_context_schema_version": 1,
            "source": self.source.value,
            "actor_issuer": self.actor_issuer,
            "actor_subject": self.actor_subject,
            "authenticated_client_id": self.authenticated_client_id,
            "end_user": self.end_user.to_mapping() if self.end_user else None,
            "agent": self.agent.to_mapping() if self.agent else None,
            "session": self.session.to_mapping() if self.session else None,
            "delegation_chain": [entry.to_mapping() for entry in self.delegation_chain],
            "assertion_audience": self.assertion_audience,
            "assertion_key_id": self.assertion_key_id,
            "assertion_key_fingerprint": self.assertion_key_fingerprint,
            "assertion_scope_digest": self.assertion_scope_digest,
            "actor_context_not_after": (
                timestamp(self.actor_context_not_after) if self.actor_context_not_after else None
            ),
        }

    def __getitem__(self, key: str) -> object:
        return self.to_mapping()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._FIELDS)

    def __len__(self) -> int:
        return len(self._FIELDS)


@dataclass(frozen=True, slots=True)
class ActorVerificationEvidence(Mapping[str, object]):
    verified_at: datetime
    observed_at: datetime
    assertion_jti_digest: str | None
    access_token_jti_digest: str | None
    introspection_observed_at: datetime | None
    introspection_fingerprint: str | None
    verification_library_version: str | None
    instance_id: str | None
    request_id: str

    _FIELDS: ClassVar[tuple[str, ...]] = (
        "evidence_schema_version",
        "verified_at",
        "observed_at",
        "assertion_jti_digest",
        "access_token_jti_digest",
        "introspection_observed_at",
        "introspection_fingerprint",
        "verification_library_version",
        "instance_id",
        "request_id",
    )

    def to_mapping(self) -> dict[str, object]:
        return {
            "evidence_schema_version": 1,
            "verified_at": timestamp(self.verified_at),
            "observed_at": timestamp(self.observed_at),
            "assertion_jti_digest": self.assertion_jti_digest,
            "access_token_jti_digest": self.access_token_jti_digest,
            "introspection_observed_at": (
                timestamp(self.introspection_observed_at)
                if self.introspection_observed_at
                else None
            ),
            "introspection_fingerprint": self.introspection_fingerprint,
            "verification_library_version": self.verification_library_version,
            "instance_id": self.instance_id,
            "request_id": self.request_id,
        }

    def __getitem__(self, key: str) -> object:
        return self.to_mapping()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._FIELDS)

    def __len__(self) -> int:
        return len(self._FIELDS)


@dataclass(frozen=True, slots=True)
class TaskOwnerIdentity(Mapping[str, object]):
    tenant_id: str
    caller_id: str
    workspace_id: str
    domain: str
    actor_source: ActorSource
    actor_issuer: str | None
    actor_subject: str | None
    authenticated_client_id: str
    end_user: EndUser | None
    agent: Agent | None
    session: SessionIdentity | None
    delegation_chain: tuple[DelegationEntry, ...]
    effective_scope_digest: str
    provider_config_id: str
    provider_revision: str

    _FIELDS: ClassVar[tuple[str, ...]] = (
        "tenant_id",
        "caller_id",
        "workspace_id",
        "domain",
        "actor_source",
        "actor_issuer",
        "actor_subject",
        "authenticated_client_id",
        "end_user",
        "agent",
        "session",
        "delegation_chain",
        "effective_scope_digest",
        "provider_config_id",
        "provider_revision",
    )

    def to_mapping(self) -> dict[str, object]:
        return {
            "tenant_id": self.tenant_id,
            "caller_id": self.caller_id,
            "workspace_id": self.workspace_id,
            "domain": self.domain,
            "actor_source": self.actor_source.value,
            "actor_issuer": self.actor_issuer,
            "actor_subject": self.actor_subject,
            "authenticated_client_id": self.authenticated_client_id,
            "end_user": self.end_user.to_mapping() if self.end_user else None,
            "agent": self.agent.to_mapping() if self.agent else None,
            "session": self.session.to_mapping() if self.session else None,
            "delegation_chain": [entry.to_mapping() for entry in self.delegation_chain],
            "effective_scope_digest": self.effective_scope_digest,
            "provider_config_id": self.provider_config_id,
            "provider_revision": self.provider_revision,
        }

    def __getitem__(self, key: str) -> object:
        return self.to_mapping()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._FIELDS)

    def __len__(self) -> int:
        return len(self._FIELDS)


@dataclass(frozen=True, slots=True)
class VerifiedActor:
    authenticated_caller: AuthenticatedCaller
    workspace_id: str
    actor_context: ActorContext
    evidence: ActorVerificationEvidence
    effective_scopes: tuple[str, ...]

    @property
    def actor_context_digest(self) -> str:
        return actor_context_digest(self.actor_context)

    @property
    def evidence_digest(self) -> str:
        return actor_verification_evidence_digest(self.evidence)

    @property
    def authorization_context_digest(self) -> str:
        return effective_authorization_context_digest(
            self.actor_context,
            self.authenticated_caller.credential_generation_digest,
        )

    @property
    def effective_scope_digest(self) -> str:
        return scope_set_digest(self.effective_scopes)

    def owner_for(
        self,
        domain: str,
        provider_config_id: str,
        provider_revision: str,
        *,
        effective_scope_digest: str | None = None,
    ) -> TaskOwnerIdentity:
        owner = TaskOwnerIdentity(
            tenant_id=self.authenticated_caller.tenant_id,
            caller_id=self.authenticated_caller.caller_id,
            workspace_id=self.workspace_id,
            domain=nonempty(domain, "domain"),
            actor_source=self.actor_context.source,
            actor_issuer=self.actor_context.actor_issuer,
            actor_subject=self.actor_context.actor_subject,
            authenticated_client_id=self.actor_context.authenticated_client_id,
            end_user=self.actor_context.end_user,
            agent=self.actor_context.agent,
            session=self.actor_context.session,
            delegation_chain=self.actor_context.delegation_chain,
            effective_scope_digest=ensure_digest(
                effective_scope_digest or self.effective_scope_digest,
                "effective_scope_digest",
            ),
            provider_config_id=nonempty(provider_config_id, "provider_config_id"),
            provider_revision=nonempty(provider_revision, "provider_revision"),
        )
        return owner

    def owner_digest(self, **owner: object) -> str:
        return task_owner_identity_digest(owner)
