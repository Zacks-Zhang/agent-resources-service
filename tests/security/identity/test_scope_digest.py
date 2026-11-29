import hashlib

import pytest
from identity_security_support import NOW, FactSource, caller, claims, sign_claims, signing_key

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.identity import CallerActorVerifier, IdentityVerificationError

pytestmark = pytest.mark.asyncio


def expected_digest(scopes: list[str]) -> str:
    canonical = canonical_bytes(sorted(set(scopes)))
    return "sha256:" + hashlib.sha256(b"effective-scope-set/v1" + canonical).hexdigest()


async def test_canonical_scope_set_digest_is_bound_to_actor_context() -> None:
    key = signing_key()
    actor = await CallerActorVerifier(FactSource.valid(key)).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    assert actor.actor_context.assertion_scope_digest == expected_digest(["tasks:read"])
    assert actor.effective_scope_digest == expected_digest(["tasks:read"])


async def test_assertion_hop_scope_digest_must_match_primary() -> None:
    key = signing_key()
    signed = claims()
    signed["delegation_chain"][0]["scope_digest"] = "sha256:" + "f" * 64
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_mismatch"


async def test_primary_stored_scope_digest_must_match_recomputed_set() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    fact = source.delegation
    assert fact is not None
    object.__setattr__(fact, "scope_digest", "sha256:" + "f" * 64)
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_mismatch"


async def test_issuer_scope_digest_must_match_recomputed_primary_set() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    fact = source.issuer_scope
    assert fact is not None
    object.__setattr__(fact, "scope_digest", "sha256:" + "e" * 64)
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "issuer_scope_mismatch"


async def test_primary_scope_set_change_without_digest_change_is_rejected() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    fact = source.delegation
    assert fact is not None
    object.__setattr__(fact, "allowed_scopes", ("tasks:read", "tasks:write"))
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_mismatch"
