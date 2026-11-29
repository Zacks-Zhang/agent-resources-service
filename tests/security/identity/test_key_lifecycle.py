from dataclasses import replace

import pytest
from identity_security_support import NOW, FactSource, caller, key_fact, sign_claims, signing_key

from ars.kernel.identity import CallerActorVerifier, FactState, IdentityVerificationError

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize(
    "fact",
    [
        replace(key_fact(signing_key()), alg="HS256"),
        replace(key_fact(signing_key()), key_id="other-key"),
        replace(
            key_fact(signing_key()),
            state=FactState.REVOKED,
            revocation_revision=1,
        ),
        replace(key_fact(signing_key()), not_after=NOW),
    ],
)
async def test_algorithm_kid_lifecycle_and_key_mismatch_fail_closed(fact: object) -> None:
    key = signing_key()
    source = FactSource.valid(key).changed(signing_key=fact)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.calls == ["key"]


async def test_unknown_kid_is_rejected_without_other_fact_lookup() -> None:
    key = signing_key()
    source = FactSource.valid(key).changed(signing_key=None)
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "key_missing"
    assert source.calls == ["key"]


async def test_retiring_key_within_validity_period_remains_usable() -> None:
    key = signing_key()
    fact = replace(key_fact(key), state=FactState.RETIRING)
    source = FactSource.valid(key).changed(signing_key=fact)
    actor = await CallerActorVerifier(source).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    assert actor.actor_context.assertion_key_id == "key-1"
