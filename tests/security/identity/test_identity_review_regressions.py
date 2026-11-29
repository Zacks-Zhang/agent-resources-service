from dataclasses import replace

import pytest
from identity_security_support import (
    NOW,
    FactSource,
    caller,
    claims,
    delegation_fact,
    key_fact,
    session_fact,
    session_identity,
    sign_claims,
    signing_key,
)

from ars.kernel.identity import (
    ActorHints,
    CallerActorVerifier,
    IdentityVerificationError,
    SessionMode,
)

pytestmark = pytest.mark.asyncio


async def test_session_fact_is_bound_to_authenticated_client() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    assert source.session is not None
    source.session = replace(source.session, client_id="client-b")
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "session_mismatch"


async def test_delegation_fact_is_bound_to_authenticated_client() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    source.delegation = replace(delegation_fact(), client_id="client-b")
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_mismatch"


async def test_delegation_verification_key_not_before_is_enforced() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    source.delegation = replace(
        delegation_fact(), verification_key_not_before=NOW.replace(minute=1)
    )
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_inactive"


async def test_grant_cannot_outlive_delegation_key() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    fact = delegation_fact()
    object.__setattr__(fact, "verification_key_not_after", NOW.replace(minute=10))
    source.delegation = fact
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_inactive"


async def test_key_lookup_uses_untrusted_issuer_and_kid() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    signed = claims()
    signed["iss"] = "https://other-issuer.example"
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.key_lookups == [("https://other-issuer.example", "key-1")]


async def test_server_managed_hint_uses_final_server_session() -> None:
    key = signing_key()
    key_value = replace(
        key_fact(key),
        session_mode=SessionMode.SERVER_MANAGED,
        allowed_session_issuers=(),
    )
    source = FactSource.valid(key).changed(signing_key=key_value)
    signed = claims()
    signed.pop("session")
    actor = await CallerActorVerifier(source).verify(
        sign_claims(key, signed),
        caller(),
        "ars://resource",
        "workspace-a",
        hints=ActorHints(session=session_identity()),
        now=NOW,
        server_session=session_fact(),
    )
    assert actor.actor_context.session == session_identity()


async def test_agent_issuer_must_match_claims_and_key_issuer() -> None:
    key = signing_key()
    signed = claims()
    signed["agent"]["issuer"] = "https://other.example"
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "caller_binding_mismatch"


@pytest.mark.parametrize("issuer", [7, ""])
async def test_untrusted_issuer_selector_is_strict(issuer: object) -> None:
    key = signing_key()
    source = FactSource.valid(key)
    signed = claims()
    signed["iss"] = issuer
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "claims_invalid"
    assert source.calls == []


async def test_delegation_verification_key_without_absolute_expiry_is_usable() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    source.delegation = replace(delegation_fact(), verification_key_not_after=None)
    actor = await CallerActorVerifier(source).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    assert actor.actor_context.delegation_chain
