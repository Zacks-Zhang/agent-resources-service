import pytest
from identity_security_support import NOW, FactSource, caller, signing_key

from ars.kernel.identity import (
    HINT_OMITTED,
    ActorHints,
    ActorSource,
    CallerActorVerifier,
    IdentityVerificationError,
)


def test_omitted_and_explicit_null_hints_are_distinct() -> None:
    assert ActorHints().end_user is HINT_OMITTED
    assert ActorHints().has_explicit_value is False
    assert ActorHints(end_user=None).has_explicit_value is True


@pytest.mark.asyncio
async def test_caller_only_never_promotes_a_hint() -> None:
    verifier = CallerActorVerifier(FactSource.valid(signing_key()))
    verified = await verifier.verify(None, caller(), "ars://resource", "workspace-a", now=NOW)

    assert verified.actor_context.source is ActorSource.CALLER_ONLY
    assert verified.actor_context.end_user is None
    assert verified.actor_context.session is None
    with pytest.raises(IdentityVerificationError) as caught:
        await verifier.verify(
            None,
            caller(),
            "ars://resource",
            "workspace-a",
            hints=ActorHints(session=None),
            now=NOW,
        )
    assert caught.value.reason == "hint_rejected"


@pytest.mark.asyncio
async def test_caller_only_with_omitted_hints_has_no_assertion_identity() -> None:
    verifier = CallerActorVerifier(FactSource.valid(signing_key()))
    verified = await verifier.verify(
        None,
        caller(),
        "ars://resource",
        "workspace-a",
        hints=ActorHints(),
        now=NOW,
    )

    assert verified.actor_context.assertion_key_id is None
    assert verified.evidence.assertion_jti_digest is None
