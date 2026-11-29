"""Immutable caller and signed-claim value objects."""

from dataclasses import dataclass, field
from datetime import datetime

from ._validation import aware_utc, ensure_digest, nonempty, string_tuple, timestamp


@dataclass(frozen=True, slots=True)
class AuthenticatedCaller:
    tenant_id: str
    caller_id: str
    client_id: str
    scopes: tuple[str, ...]
    credential_generation_digest: str
    not_after: datetime

    def __post_init__(self) -> None:
        nonempty(self.tenant_id, "tenant_id")
        nonempty(self.caller_id, "caller_id")
        nonempty(self.client_id, "client_id")
        object.__setattr__(self, "scopes", string_tuple(self.scopes, "scopes", require_item=False))
        ensure_digest(self.credential_generation_digest, "credential_generation_digest")
        object.__setattr__(self, "not_after", aware_utc(self.not_after, "not_after"))


@dataclass(frozen=True, slots=True)
class EndUser:
    issuer: str
    subject: str

    def __post_init__(self) -> None:
        nonempty(self.issuer, "end_user.issuer")
        nonempty(self.subject, "end_user.subject")

    def to_mapping(self) -> dict[str, str]:
        return {"issuer": self.issuer, "subject": self.subject}


@dataclass(frozen=True, slots=True)
class Agent:
    issuer: str
    id: str

    def __post_init__(self) -> None:
        nonempty(self.issuer, "agent.issuer")
        nonempty(self.id, "agent.id")

    def to_mapping(self) -> dict[str, str]:
        return {"issuer": self.issuer, "id": self.id}


@dataclass(frozen=True, slots=True)
class SessionIdentity:
    issuer: str
    id: str
    epoch: str

    def __post_init__(self) -> None:
        nonempty(self.issuer, "session.issuer")
        nonempty(self.id, "session.id")
        nonempty(self.epoch, "session.epoch")

    def to_mapping(self) -> dict[str, str]:
        return {"issuer": self.issuer, "id": self.id, "epoch": self.epoch}


@dataclass(frozen=True, slots=True)
class DelegationEntry:
    grant_ref: str
    issuer: str
    subject: str
    audience: str
    scope_digest: str
    expires_at: datetime

    def __post_init__(self) -> None:
        nonempty(self.grant_ref, "grant_ref")
        nonempty(self.issuer, "delegation issuer")
        nonempty(self.subject, "delegation subject")
        nonempty(self.audience, "delegation audience")
        ensure_digest(self.scope_digest, "scope_digest")
        object.__setattr__(self, "expires_at", aware_utc(self.expires_at, "expires_at"))

    def to_mapping(self) -> dict[str, object]:
        return {
            "grant_ref": self.grant_ref,
            "issuer": self.issuer,
            "subject": self.subject,
            "audience": self.audience,
            "scope_digest": self.scope_digest,
            "expires_at": timestamp(self.expires_at),
        }


@dataclass(frozen=True, slots=True)
class OmittedHint:
    def __repr__(self) -> str:
        return "HINT_OMITTED"


HINT_OMITTED = OmittedHint()
HintValue = EndUser | Agent | SessionIdentity | tuple[DelegationEntry, ...] | None | OmittedHint


@dataclass(frozen=True, slots=True)
class ActorHints:
    end_user: HintValue = HINT_OMITTED
    agent: HintValue = HINT_OMITTED
    session: HintValue = HINT_OMITTED
    delegation_chain: HintValue = HINT_OMITTED

    @property
    def has_explicit_value(self) -> bool:
        return any(
            value is not HINT_OMITTED
            for value in (self.end_user, self.agent, self.session, self.delegation_chain)
        )


@dataclass(frozen=True, slots=True)
class CallerActorClaims:
    issuer: str
    audience: str
    subject: str
    caller_id: str
    tenant_id: str
    workspace_scope: tuple[str, ...]
    end_user: EndUser
    agent: Agent
    session: SessionIdentity | None
    delegation_chain: tuple[DelegationEntry, ...]
    scope: tuple[str, ...]
    issued_at: int
    not_before: int
    expires_at: int
    jti: str = field(repr=False)

    def __post_init__(self) -> None:
        for value, name in (
            (self.issuer, "issuer"),
            (self.subject, "subject"),
            (self.caller_id, "caller_id"),
            (self.tenant_id, "tenant_id"),
            (self.jti, "jti"),
        ):
            nonempty(value, name)
        nonempty(self.audience, "audience")
        object.__setattr__(
            self, "workspace_scope", string_tuple(self.workspace_scope, "workspace_scope")
        )
        object.__setattr__(self, "scope", string_tuple(self.scope, "scope"))
        object.__setattr__(self, "delegation_chain", tuple(self.delegation_chain))
