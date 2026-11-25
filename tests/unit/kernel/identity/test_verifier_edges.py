import hashlib
import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from joserfc import jwk, jws

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.identity import (
    AuthenticatedCaller,
    CallerActorVerifier,
    DelegationEntry,
    DelegationFact,
    FactState,
    IdentityVerificationError,
    IssuerScopeFact,
    SessionFact,
    SessionIdentity,
    SessionMode,
    SigningKeyFact,
    VerificationReason,
)

NOW = datetime(2026, 11, 25, 3, 0, tzinfo=UTC)
DIGEST = "sha256:" + "1" * 64
SCOPE_DIGEST = (
    "sha256:"
    + hashlib.sha256(b"effective-scope-set/v1" + canonical_bytes(["tasks:read"])).hexdigest()
)
WRITE_SCOPE_DIGEST = (
    "sha256:"
    + hashlib.sha256(b"effective-scope-set/v1" + canonical_bytes(["tasks:write"])).hexdigest()
)


def signing_key() -> jwk.OKPKey:
    return jwk.generate_key("OKP", "Ed25519", {"kid": "key-1"}, private=True)


def caller() -> AuthenticatedCaller:
    return AuthenticatedCaller(
        "tenant-a",
        "caller-a",
        "client-a",
        ("tasks:read", "tasks:write"),
        DIGEST,
        NOW + timedelta(hours=1),
    )


def claims() -> dict[str, Any]:
    timestamp = int(NOW.timestamp())
    return {
        "iss": "https://issuer.example",
        "aud": "ars://resource",
        "sub": "actor-a",
        "caller_id": "caller-a",
        "tenant_id": "tenant-a",
        "workspace_scope": ["workspace-a"],
        "end_user": {"issuer": "https://idp.example", "subject": "user-a"},
        "agent": {"issuer": "https://issuer.example", "id": "agent-a"},
        "session": {"issuer": "https://issuer.example", "id": "session-a", "epoch": "7"},
        "delegation_chain": [
            {
                "grant_ref": "grant-a",
                "issuer": "https://issuer.example",
                "subject": "actor-a",
                "audience": "ars://resource",
                "scope_digest": SCOPE_DIGEST,
                "expires_at": "2026-11-25T03:30:00Z",
            }
        ],
        "scope": ["tasks:read"],
        "iat": timestamp - 10,
        "nbf": timestamp - 10,
        "exp": timestamp + 300,
        "jti": "assertion-jti",
    }


def key_fact(key: jwk.OKPKey) -> SigningKeyFact:
    material = key.as_dict(private=False)
    public = json.dumps({"crv": material["crv"], "kty": material["kty"], "x": material["x"]})
    return SigningKeyFact(
        "tenant-a",
        "caller-a",
        "https://issuer.example",
        "key-1",
        public,
        "EdDSA",
        ("client-a",),
        ("ars://resource",),
        ("workspace-a",),
        ("https://idp.example",),
        ("agent-a",),
        ("tasks:read",),
        ("https://issuer.example",),
        SessionMode.CALLER_ASSERTED,
        FactState.ACTIVE,
        NOW - timedelta(hours=1),
        None,
        0,
    )


def session() -> SessionIdentity:
    return SessionIdentity("https://issuer.example", "session-a", "7")


def session_fact() -> SessionFact:
    return SessionFact(
        "tenant-a",
        "caller-a",
        "client-a",
        session(),
        FactState.ACTIVE,
        1,
        NOW - timedelta(hours=1),
        NOW + timedelta(hours=1),
    )


def delegation_entry() -> DelegationEntry:
    return DelegationEntry(
        "grant-a",
        "https://issuer.example",
        "actor-a",
        "ars://resource",
        SCOPE_DIGEST,
        datetime(2026, 11, 25, 3, 30, tzinfo=UTC),
    )


def delegation_fact() -> DelegationFact:
    entry = delegation_entry()
    return DelegationFact(
        "tenant-a",
        "caller-a",
        "client-a",
        entry.grant_ref,
        entry.issuer,
        entry.subject,
        entry.audience,
        entry.scope_digest,
        ("tasks:read",),
        entry.expires_at,
        "delegation-key-a",
        1,
        FactState.ACTIVE,
        NOW - timedelta(hours=1),
        NOW + timedelta(hours=1),
        FactState.ACTIVE,
        1,
    )


def issuer_scope() -> IssuerScopeFact:
    return IssuerScopeFact(
        "tenant-a",
        "caller-a",
        "https://issuer.example",
        ("tasks:read",),
        SCOPE_DIGEST,
        FactState.ACTIVE,
        1,
        NOW - timedelta(hours=1),
        NOW + timedelta(hours=1),
    )


def sign(key: jwk.OKPKey, value: dict[str, Any] | None = None) -> str:
    payload = json.dumps(value or claims(), separators=(",", ":"), sort_keys=True)
    return jws.serialize_compact(
        {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}, payload, key, algorithms={"EdDSA"}
    )


@dataclass
class Source:
    signing_key: SigningKeyFact | None
    session: SessionFact | None
    delegation: DelegationFact | None
    issuer_scope: IssuerScopeFact | None
    calls: list[str]

    @classmethod
    def valid(cls, key: jwk.OKPKey) -> "Source":
        return cls(key_fact(key), session_fact(), delegation_fact(), issuer_scope(), [])

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        self.calls.append("key")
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


def test_verifier_configuration_rejects_invalid_values() -> None:
    source = Source.valid(signing_key())
    with pytest.raises(ValueError):
        CallerActorVerifier(source, max_clock_skew_seconds=-1)
    with pytest.raises(ValueError):
        CallerActorVerifier(source, request_id="")


@pytest.mark.asyncio
async def test_expired_caller_and_blank_request_bindings_fail_closed() -> None:
    verifier = CallerActorVerifier(Source.valid(signing_key()))
    for changed_caller, audience, workspace, now in (
        (replace(caller(), not_after=NOW), "aud", "workspace-a", NOW),
        (caller(), "aud", "", NOW),
        (caller(), "", "workspace-a", NOW),
        (caller(), "aud", "workspace-a", datetime(2026, 11, 25)),
    ):
        with pytest.raises((IdentityVerificationError, ValueError)):
            await verifier.verify(None, changed_caller, audience, workspace, now=now)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("iat", "nbf", "exp"),
    [(101, 100, 200), (90, 200, 200), (161, 100, 300), (90, 161, 300)],
)
async def test_numeric_date_ordering_and_skew_fail_closed(iat: int, nbf: int, exp: int) -> None:
    key = signing_key()
    signed = claims()
    base = int(NOW.timestamp()) - 100
    signed["iat"] = base + iat
    signed["nbf"] = base + nbf
    signed["exp"] = base + exp
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(Source.valid(key)).verify(
            sign(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "time_invalid"


@pytest.mark.asyncio
async def test_empty_delegation_chain_is_a_valid_signed_actor_path() -> None:
    key = signing_key()
    signed = claims()
    signed["delegation_chain"] = []
    source = Source.valid(key)
    actor = await CallerActorVerifier(source).verify(
        sign(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
    )
    assert actor.actor_context.delegation_chain == ()
    assert "delegation" not in source.calls


class IdentityFailure(Source):
    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)


class GenericFailure(Source):
    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        raise RuntimeError("sentinel-secret")


class BadKey(Source):
    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        return cast(SigningKeyFact | None, object())


@pytest.mark.asyncio
@pytest.mark.parametrize("source_type", [IdentityFailure, GenericFailure, BadKey])
async def test_fact_source_failures_are_normalized_without_leaking(
    source_type: type[Source],
) -> None:
    key = signing_key()
    source = source_type(key_fact(key), session_fact(), delegation_fact(), issuer_scope(), [])
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert "sentinel-secret" not in str(caught.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["session", "issuer_scope", "delegation"])
async def test_non_fact_objects_from_source_are_rejected(field: str) -> None:
    key = signing_key()
    source = replace(Source.valid(key), **{field: object()})
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.code == "invalid_identity"


@pytest.mark.asyncio
async def test_valid_short_token_without_maximum_lifetime_is_accepted() -> None:
    key = signing_key()
    signed = claims()
    now = int(NOW.timestamp())
    signed["iat"] = now - 20
    signed["nbf"] = now - 10
    signed["exp"] = now + 80
    actor = await CallerActorVerifier(Source.valid(key)).verify(
        sign(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
    )
    assert actor.actor_context.actor_subject == "actor-a"


@pytest.mark.asyncio
async def test_schema_safe_but_unrepresentable_timestamp_is_rejected() -> None:
    key = signing_key()
    signed = claims()
    signed["exp"] = 9_007_199_254_740_991
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(Source.valid(key)).verify(
            sign(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "time_invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fact",
    [
        None,
        replace(issuer_scope(), state=FactState.REVOKED),
        replace(issuer_scope(), not_after=NOW),
        replace(issuer_scope(), allowed_scopes=("tasks:write",), scope_digest=WRITE_SCOPE_DIGEST),
    ],
)
async def test_missing_inactive_or_narrow_issuer_scope_fails_closed(fact: object) -> None:
    key = signing_key()
    source = replace(Source.valid(key), issuer_scope=fact)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            sign(key), caller(), "ars://resource", "workspace-a", now=NOW
        )


@pytest.mark.asyncio
async def test_delegation_final_subject_must_equal_assertion_subject() -> None:
    key = signing_key()
    signed = claims()
    signed["sub"] = "other-actor"
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(Source.valid(key)).verify(
            sign(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_mismatch"


@pytest.mark.asyncio
async def test_issuer_scope_stored_digest_corruption_is_rejected() -> None:
    key = signing_key()
    source = Source.valid(key)
    fact = source.issuer_scope
    assert isinstance(fact, IssuerScopeFact)
    object.__setattr__(fact, "scope_digest", "sha256:" + "f" * 64)
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "issuer_scope_mismatch"
