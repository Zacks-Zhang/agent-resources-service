"""Immutable primary facts consumed by caller assertion verification."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol, runtime_checkable

from ._validation import (
    aware_utc,
    ensure_digest,
    nonempty,
    positive_integer,
    scope_set_digest,
    string_tuple,
)
from .models import AuthenticatedCaller, DelegationEntry, SessionIdentity


class FactState(StrEnum):
    ACTIVE = "ACTIVE"
    RETIRING = "RETIRING"
    REVOKED = "REVOKED"


class SessionMode(StrEnum):
    SERVER_MANAGED = "SERVER_MANAGED"
    CALLER_ASSERTED = "CALLER_ASSERTED"


def lifecycle_is_usable(
    state: FactState, not_before: datetime, not_after: datetime | None, now: datetime
) -> bool:
    return (
        state in {FactState.ACTIVE, FactState.RETIRING}
        and not_before <= now
        and (not_after is None or now < not_after)
    )


@dataclass(frozen=True, slots=True)
class SigningKeyFact:
    tenant_id: str
    caller_id: str
    issuer: str
    key_id: str
    public_key: str
    alg: str
    allowed_client_ids: tuple[str, ...]
    allowed_audiences: tuple[str, ...]
    allowed_workspaces: tuple[str, ...]
    allowed_end_user_issuers: tuple[str, ...]
    allowed_agent_ids: tuple[str, ...]
    allowed_agent_scopes: tuple[str, ...]
    allowed_session_issuers: tuple[str, ...]
    session_mode: SessionMode
    state: FactState
    not_before: datetime
    not_after: datetime | None
    revocation_revision: int

    def __post_init__(self) -> None:
        for value, name in (
            (self.tenant_id, "tenant_id"),
            (self.caller_id, "caller_id"),
            (self.issuer, "issuer"),
            (self.key_id, "key_id"),
            (self.public_key, "public_key"),
            (self.alg, "alg"),
        ):
            nonempty(value, name)
        for name in (
            "allowed_client_ids",
            "allowed_audiences",
            "allowed_workspaces",
            "allowed_end_user_issuers",
            "allowed_agent_ids",
            "allowed_agent_scopes",
            "allowed_session_issuers",
        ):
            object.__setattr__(
                self, name, string_tuple(getattr(self, name), name, require_item=False)
            )
        object.__setattr__(self, "session_mode", SessionMode(self.session_mode))
        object.__setattr__(self, "state", FactState(self.state))
        object.__setattr__(self, "not_before", aware_utc(self.not_before, "not_before"))
        if self.not_after is not None:
            object.__setattr__(self, "not_after", aware_utc(self.not_after, "not_after"))
        object.__setattr__(
            self, "revocation_revision", positive_integer(self.revocation_revision, "revision")
        )

    @property
    def usable(self) -> bool:
        return self.state is not FactState.REVOKED and (
            self.revocation_revision == 0 if self.state is not FactState.REVOKED else False
        )


@dataclass(frozen=True, slots=True)
class SessionFact:
    tenant_id: str
    caller_id: str
    client_id: str
    session: SessionIdentity
    state: FactState
    revision: int
    not_before: datetime
    not_after: datetime | None

    def __post_init__(self) -> None:
        nonempty(self.tenant_id, "tenant_id")
        nonempty(self.caller_id, "caller_id")
        nonempty(self.client_id, "client_id")
        object.__setattr__(self, "state", FactState(self.state))
        object.__setattr__(
            self, "revision", positive_integer(self.revision, "revision", allow_zero=False)
        )
        object.__setattr__(self, "not_before", aware_utc(self.not_before, "not_before"))
        if self.not_after is not None:
            object.__setattr__(self, "not_after", aware_utc(self.not_after, "not_after"))

    @property
    def identity(self) -> SessionIdentity:
        return self.session


@dataclass(frozen=True, slots=True)
class DelegationFact:
    tenant_id: str
    caller_id: str
    client_id: str
    grant_ref: str
    issuer: str
    subject: str
    audience: str
    scope_digest: str
    allowed_scopes: tuple[str, ...]
    expires_at: datetime
    verification_key_id: str
    verification_key_revision: int
    verification_key_state: FactState
    verification_key_not_before: datetime
    verification_key_not_after: datetime | None
    state: FactState
    revision: int

    def __post_init__(self) -> None:
        for value, name in (
            (self.tenant_id, "tenant_id"),
            (self.caller_id, "caller_id"),
            (self.client_id, "client_id"),
            (self.grant_ref, "grant_ref"),
            (self.issuer, "issuer"),
            (self.subject, "subject"),
            (self.audience, "audience"),
            (self.client_id, "client_id"),
            (self.verification_key_id, "verification_key_id"),
        ):
            nonempty(value, name)
        ensure_digest(self.scope_digest, "scope_digest")
        object.__setattr__(
            self, "allowed_scopes", string_tuple(self.allowed_scopes, "allowed_scopes")
        )
        if scope_set_digest(self.allowed_scopes) != self.scope_digest:
            raise ValueError("scope_digest does not match canonical scopes")
        object.__setattr__(self, "expires_at", aware_utc(self.expires_at, "expires_at"))
        object.__setattr__(
            self,
            "verification_key_revision",
            positive_integer(
                self.verification_key_revision, "verification_key_revision", allow_zero=False
            ),
        )
        object.__setattr__(self, "verification_key_state", FactState(self.verification_key_state))
        object.__setattr__(
            self,
            "verification_key_not_before",
            aware_utc(self.verification_key_not_before, "verification_key_not_before"),
        )
        if self.verification_key_not_after is not None:
            object.__setattr__(
                self,
                "verification_key_not_after",
                aware_utc(self.verification_key_not_after, "verification_key_not_after"),
            )
            if self.expires_at > self.verification_key_not_after:
                raise ValueError("delegation expires after verification key")
        object.__setattr__(self, "state", FactState(self.state))
        object.__setattr__(
            self, "revision", positive_integer(self.revision, "revision", allow_zero=False)
        )

    def matches(self, entry: DelegationEntry) -> bool:
        return (
            self.grant_ref == entry.grant_ref
            and self.issuer == entry.issuer
            and self.subject == entry.subject
            and self.audience == entry.audience
            and self.scope_digest == entry.scope_digest
            and self.expires_at == entry.expires_at
        )


@dataclass(frozen=True, slots=True)
class IssuerScopeFact:
    tenant_id: str
    caller_id: str
    issuer: str
    allowed_scopes: tuple[str, ...]
    scope_digest: str
    state: FactState
    revision: int
    not_before: datetime
    not_after: datetime | None

    def __post_init__(self) -> None:
        nonempty(self.tenant_id, "tenant_id")
        nonempty(self.caller_id, "caller_id")
        nonempty(self.issuer, "issuer")
        object.__setattr__(
            self, "allowed_scopes", string_tuple(self.allowed_scopes, "allowed_scopes")
        )
        ensure_digest(self.scope_digest, "scope_digest")
        if scope_set_digest(self.allowed_scopes) != self.scope_digest:
            raise ValueError("scope_digest does not match canonical scopes")
        object.__setattr__(self, "state", FactState(self.state))
        object.__setattr__(
            self, "revision", positive_integer(self.revision, "revision", allow_zero=False)
        )
        object.__setattr__(self, "not_before", aware_utc(self.not_before, "not_before"))
        if self.not_after is not None:
            object.__setattr__(self, "not_after", aware_utc(self.not_after, "not_after"))


@runtime_checkable
class IdentityFactSource(Protocol):
    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None: ...

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None: ...

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None: ...

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None: ...
