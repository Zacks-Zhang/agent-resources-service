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
from joserfc import jwk
from joserfc.util import urlsafe_b64decode

from ars.kernel.identity import CallerActorVerifier, SessionIdentity, key_fingerprint


def test_fingerprint_reencodes_rfc7638_digest_without_hashing_text() -> None:
    key = signing_key()
    fact = key_fact(key)
    public = key.as_dict(private=False)
    material = {"crv": public["crv"], "kty": public["kty"], "x": public["x"]}
    thumbprint = jwk.thumbprint(material)
    expected = "sha256:" + urlsafe_b64decode(thumbprint.encode("ascii")).hex()

    assert key_fingerprint(fact) == expected


@pytest.mark.asyncio
async def test_key_rotation_changes_actor_and_evidence_but_not_owner() -> None:
    old_key = signing_key("key-1")
    new_key = signing_key("key-2")
    old_actor = await CallerActorVerifier(FactSource.valid(old_key)).verify(
        sign_claims(old_key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    rotated = claims()
    rotated["jti"] = "rotated-jti"
    new_actor = await CallerActorVerifier(FactSource.valid(new_key)).verify(
        sign_claims(new_key, rotated, kid="key-2"),
        caller(),
        "ars://resource",
        "workspace-a",
        now=NOW,
    )
    old_owner = old_actor.owner_for("mcp", "provider-a", "revision-7")
    new_owner = new_actor.owner_for("mcp", "provider-a", "revision-7")

    assert old_actor.actor_context_digest != new_actor.actor_context_digest
    assert old_actor.evidence_digest != new_actor.evidence_digest
    assert old_actor.owner_digest(**old_owner) == new_actor.owner_digest(**new_owner)


@pytest.mark.asyncio
async def test_jti_and_time_change_evidence_only_and_session_epoch_changes_owner() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    first = await CallerActorVerifier(source).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    rotated_claims = claims()
    rotated_claims["jti"] = "different-jti"
    second = await CallerActorVerifier(source).verify(
        sign_claims(key, rotated_claims),
        caller(),
        "ars://resource",
        "workspace-a",
        now=NOW.replace(minute=1),
    )
    epoch_session = SessionIdentity("https://issuer.example", "session-a", "8")
    epoch_claims = claims()
    epoch_claims["session"] = epoch_session.to_mapping()
    epoch_source = source.changed(session=replace(session_fact(), session=epoch_session))
    epoch_actor = await CallerActorVerifier(epoch_source).verify(
        sign_claims(key, epoch_claims), caller(), "ars://resource", "workspace-a", now=NOW
    )

    first_owner = first.owner_for("mcp", "provider-a", "revision-7")
    second_owner = second.owner_for("mcp", "provider-a", "revision-7")
    epoch_owner = epoch_actor.owner_for("mcp", "provider-a", "revision-7")
    assert first.actor_context_digest == second.actor_context_digest
    assert first.evidence_digest != second.evidence_digest
    assert first.owner_digest(**first_owner) == second.owner_digest(**second_owner)
    assert first.owner_digest(**first_owner) != epoch_actor.owner_digest(**epoch_owner)
