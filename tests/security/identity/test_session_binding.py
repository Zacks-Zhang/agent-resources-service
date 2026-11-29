from dataclasses import replace

import pytest
from identity_security_support import (
    NOW,
    FactSource,
    caller,
    claims,
    key_fact,
    session_fact,
    sign_claims,
    signing_key,
)

from ars.kernel.identity import (
    CallerActorVerifier,
    FactState,
    IdentityVerificationError,
    SessionIdentity,
    SessionMode,
)

pytestmark = pytest.mark.asyncio


async def test_caller_asserted_requires_session_and_allowed_issuer() -> None:
    key = signing_key()
    without_session = claims()
    without_session.pop("session")
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key, without_session), caller(), "ars://resource", "workspace-a", now=NOW
        )


async def test_session_epoch_or_issuer_mismatch_is_rejected() -> None:
    key = signing_key()
    signed = claims()
    signed["session"]["epoch"] = "8"
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "session_mismatch"


async def test_revoked_or_missing_session_fact_fails_closed() -> None:
    key = signing_key()
    for session in (
        None,
        replace(session_fact(), state=FactState.REVOKED),
        replace(session_fact(), not_after=NOW),
        replace(
            session_fact(), session=SessionIdentity("https://issuer.example", "session-a", "8")
        ),
    ):
        source = FactSource.valid(key).changed(session=session)
        with pytest.raises(IdentityVerificationError):
            await CallerActorVerifier(source).verify(
                sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
            )


async def test_server_managed_uses_exact_server_session_record() -> None:
    key = signing_key()
    fact = replace(
        key_fact(key),
        session_mode=SessionMode.SERVER_MANAGED,
        allowed_session_issuers=(),
    )
    source = FactSource.valid(key).changed(signing_key=fact)
    signed = claims()
    signed.pop("session")
    actor = await CallerActorVerifier(source).verify(
        sign_claims(key, signed),
        caller(),
        "ars://resource",
        "workspace-a",
        server_session=session_fact(),
        now=NOW,
    )
    assert actor.actor_context.session == session_fact().session


async def test_server_managed_stale_or_missing_session_fails_closed() -> None:
    key = signing_key()
    fact = replace(
        key_fact(key),
        session_mode=SessionMode.SERVER_MANAGED,
        allowed_session_issuers=(),
    )
    source = FactSource.valid(key).changed(signing_key=fact)
    signed = claims()
    signed.pop("session")
    stale = replace(session_fact(), revision=2)
    for server_session in (None, stale):
        with pytest.raises(IdentityVerificationError):
            await CallerActorVerifier(source).verify(
                sign_claims(key, signed),
                caller(),
                "ars://resource",
                "workspace-a",
                server_session=server_session,
                now=NOW,
            )
