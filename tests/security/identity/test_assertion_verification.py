import pytest
from identity_security_support import NOW, FactSource, caller, sign_claims, signing_key

from ars.kernel.identity import (
    ActorSource,
    Agent,
    CallerActorVerifier,
    EndUser,
    SessionIdentity,
)

pytestmark = pytest.mark.asyncio


async def test_real_ed25519_assertion_binds_complete_actor_context() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    actor = await CallerActorVerifier(source).verify(
        sign_claims(key),
        caller(),
        "ars://resource",
        "workspace-a",
        now=NOW,
    )

    assert actor.actor_context.source is ActorSource.CALLER_ASSERTION
    assert actor.actor_context.authenticated_client_id == "client-a"
    assert actor.actor_context.end_user == EndUser("https://idp.example", "user-a")
    assert actor.actor_context.agent == Agent("https://issuer.example", "agent-a")
    assert actor.actor_context.session == SessionIdentity(
        "https://issuer.example", "session-a", "7"
    )
    assert actor.actor_context["source"] == "CALLER_ASSERTION"
    jti_digest = actor.evidence["assertion_jti_digest"]
    assert isinstance(jti_digest, str)
    assert jti_digest.startswith("sha256:")
    assert source.calls == ["key", "session", "issuer_scope", "delegation"]
    assert "sentinel-assertion-jti" not in repr(actor)
    assert "sentinel-assertion-jti" not in repr(actor.evidence)
