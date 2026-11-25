import pytest
from identity_security_support import NOW, FactSource, caller, sign_claims, signing_key

from ars.kernel.identity import ActorHints, CallerActorVerifier, IdentityVerificationError

pytestmark = pytest.mark.asyncio


async def test_exact_hints_do_not_change_verified_actor() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    verified = await CallerActorVerifier(source).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    hints = ActorHints(
        end_user=verified.actor_context.end_user,
        agent=verified.actor_context.agent,
        session=verified.actor_context.session,
        delegation_chain=verified.actor_context.delegation_chain,
    )
    verified_with_hints = await CallerActorVerifier(source).verify(
        sign_claims(key),
        caller(),
        "ars://resource",
        "workspace-a",
        hints=hints,
        now=NOW,
    )

    assert verified_with_hints.actor_context_digest == verified.actor_context_digest


@pytest.mark.parametrize(
    "hint",
    [
        ActorHints(end_user=None),
        ActorHints(agent=None),
        ActorHints(session=None),
        ActorHints(delegation_chain=()),
    ],
)
async def test_hint_mismatch_is_rejected(hint: ActorHints) -> None:
    key = signing_key()
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key),
            caller(),
            "ars://resource",
            "workspace-a",
            hints=hint,
            now=NOW,
        )

    assert caught.value.code == "invalid_identity"
    assert caught.value.reason == "hint_rejected"
