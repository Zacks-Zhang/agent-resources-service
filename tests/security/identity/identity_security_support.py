"""Real Ed25519 and primary-fact fixtures for identity security tests."""

import hashlib
import json
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from joserfc import jwk, jws

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.identity import (
    AuthenticatedCaller,
    DelegationEntry,
    DelegationFact,
    FactState,
    IssuerScopeFact,
    SessionFact,
    SessionIdentity,
    SessionMode,
    SigningKeyFact,
)

NOW = datetime(2026, 11, 25, 3, 0, tzinfo=UTC)
DIGEST = "sha256:" + "1" * 64
DELEGATION_DIGEST = (
    "sha256:"
    + hashlib.sha256(b"effective-scope-set/v1" + canonical_bytes(["tasks:read"])).hexdigest()
)
SECRET_JTI = "sentinel-assertion-jti"


def signing_key(kid: str = "key-1") -> jwk.OKPKey:
    return jwk.generate_key("OKP", "Ed25519", {"kid": kid}, private=True)


def public_json(key: jwk.OKPKey) -> str:
    material = key.as_dict(private=False)
    value = {"crv": material["crv"], "kty": material["kty"], "x": material["x"]}
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def caller() -> AuthenticatedCaller:
    return AuthenticatedCaller(
        tenant_id="tenant-a",
        caller_id="caller-a",
        client_id="client-a",
        scopes=("tasks:read", "tasks:write"),
        credential_generation_digest=DIGEST,
        not_after=NOW + timedelta(hours=1),
    )


def claims() -> dict[str, Any]:
    now = int(NOW.timestamp())
    return {
        "iss": "https://issuer.example",
        "aud": "ars://resource",
        "sub": "actor-a",
        "caller_id": "caller-a",
        "tenant_id": "tenant-a",
        "workspace_scope": ["workspace-a"],
        "end_user": {"issuer": "https://idp.example", "subject": "user-a"},
        "agent": {"issuer": "https://issuer.example", "id": "agent-a"},
        "session": {
            "issuer": "https://issuer.example",
            "id": "session-a",
            "epoch": "7",
        },
        "delegation_chain": [
            {
                "grant_ref": "grant-a",
                "issuer": "https://issuer.example",
                "subject": "actor-a",
                "audience": "ars://resource",
                "scope_digest": DELEGATION_DIGEST,
                "expires_at": "2026-11-25T03:30:00Z",
            }
        ],
        "scope": ["tasks:read"],
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 300,
        "jti": SECRET_JTI,
    }


def delegation_entry() -> DelegationEntry:
    value = claims()["delegation_chain"][0]
    return DelegationEntry(
        grant_ref=value["grant_ref"],
        issuer=value["issuer"],
        subject=value["subject"],
        audience=value["audience"],
        scope_digest=value["scope_digest"],
        expires_at=datetime(2026, 11, 25, 3, 30, tzinfo=UTC),
    )


def session_identity() -> SessionIdentity:
    return SessionIdentity(
        issuer="https://issuer.example",
        id="session-a",
        epoch="7",
    )


def key_fact(key: jwk.OKPKey, kid: str = "key-1") -> SigningKeyFact:
    return SigningKeyFact(
        tenant_id="tenant-a",
        caller_id="caller-a",
        issuer="https://issuer.example",
        key_id=kid,
        public_key=public_json(key),
        alg="EdDSA",
        allowed_client_ids=("client-a",),
        allowed_audiences=("ars://resource",),
        allowed_workspaces=("workspace-a",),
        allowed_end_user_issuers=("https://idp.example",),
        allowed_agent_ids=("agent-a",),
        allowed_agent_scopes=("tasks:read",),
        allowed_session_issuers=("https://issuer.example",),
        session_mode=SessionMode.CALLER_ASSERTED,
        state=FactState.ACTIVE,
        not_before=NOW - timedelta(hours=1),
        not_after=None,
        revocation_revision=0,
    )


def session_fact() -> SessionFact:
    return SessionFact(
        tenant_id="tenant-a",
        caller_id="caller-a",
        client_id="client-a",
        session=session_identity(),
        state=FactState.ACTIVE,
        revision=1,
        not_before=NOW - timedelta(hours=1),
        not_after=NOW + timedelta(hours=1),
    )


def delegation_fact() -> DelegationFact:
    entry = delegation_entry()
    return DelegationFact(
        tenant_id="tenant-a",
        caller_id="caller-a",
        client_id="client-a",
        grant_ref=entry.grant_ref,
        issuer=entry.issuer,
        subject=entry.subject,
        audience=entry.audience,
        scope_digest=entry.scope_digest,
        allowed_scopes=("tasks:read",),
        expires_at=entry.expires_at,
        verification_key_id="delegation-key-1",
        verification_key_revision=1,
        verification_key_state=FactState.ACTIVE,
        verification_key_not_before=NOW - timedelta(hours=1),
        verification_key_not_after=NOW + timedelta(hours=1),
        state=FactState.ACTIVE,
        revision=1,
    )


def issuer_scope_fact() -> IssuerScopeFact:
    return IssuerScopeFact(
        tenant_id="tenant-a",
        caller_id="caller-a",
        issuer="https://issuer.example",
        allowed_scopes=("tasks:read",),
        scope_digest=DELEGATION_DIGEST,
        state=FactState.ACTIVE,
        revision=1,
        not_before=NOW - timedelta(hours=1),
        not_after=NOW + timedelta(hours=1),
    )


def sign_claims(
    private_key: jwk.OKPKey,
    value: dict[str, Any] | None = None,
    *,
    kid: str = "key-1",
    header: dict[str, Any] | None = None,
) -> str:
    protected = {"alg": "EdDSA", "kid": kid, "typ": "JWT"}
    if header is not None:
        protected = header
    payload = json.dumps(value or claims(), separators=(",", ":"), sort_keys=True)
    return jws.serialize_compact(protected, payload, private_key, algorithms={"EdDSA"})


@dataclass
class FactSource:
    signing_key: SigningKeyFact | None
    session: SessionFact | None
    delegation: DelegationFact | None
    issuer_scope: IssuerScopeFact | None
    calls: list[str]
    key_lookups: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def valid(cls, key: jwk.OKPKey) -> "FactSource":
        return cls(
            key_fact(key, str(key.kid)), session_fact(), delegation_fact(), issuer_scope_fact(), []
        )

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        self.calls.append("key")
        self.key_lookups.append((issuer, kid))
        return self.signing_key

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        self.calls.append("session")
        return self.session

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        self.calls.append("delegation")
        return self.delegation

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        self.calls.append("issuer_scope")
        return self.issuer_scope

    def changed(self, **changes: object) -> "FactSource":
        return replace(self, calls=[], **changes)
