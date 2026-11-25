from copy import deepcopy
from dataclasses import replace

import pytest
from identity_security_support import (
    NOW,
    FactSource,
    caller,
    claims,
    delegation_fact,
    sign_claims,
    signing_key,
)

from ars.kernel.identity import (
    CallerActorVerifier,
    FactState,
    IdentityVerificationError,
)

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("issuer", "https://other-issuer.example"),
        ("audience", "ars://other"),
        ("subject", "other-actor"),
    ],
)
async def test_chain_continuity_and_final_subject_are_exact(field: str, value: str) -> None:
    key = signing_key()
    signed = claims()
    signed["delegation_chain"][0][field] = value
    source = FactSource.valid(key)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )


@pytest.mark.parametrize(
    "fact",
    [
        None,
        replace(delegation_fact(), state=FactState.REVOKED),
        replace(delegation_fact(), verification_key_state=FactState.REVOKED),
        replace(delegation_fact(), subject="other"),
    ],
)
async def test_missing_revoked_or_mismatched_delegation_fact_fails_closed(fact: object) -> None:
    key = signing_key()
    source = FactSource.valid(key).changed(delegation=fact)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )


async def test_duplicate_grant_or_chain_reordering_is_rejected() -> None:
    key = signing_key()
    signed = claims()
    first = deepcopy(signed["delegation_chain"][0])
    second = deepcopy(first)
    second["issuer"] = first["subject"]
    signed["delegation_chain"] = [first, second]
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key, signed), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "delegation_mismatch"


async def test_delegation_verification_key_rotation_preserves_owner() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    first = await CallerActorVerifier(source).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    delegation = source.delegation
    assert delegation is not None
    rotated = replace(
        delegation,
        verification_key_id="delegation-key-2",
        verification_key_revision=2,
    )
    second = await CallerActorVerifier(source.changed(delegation=rotated)).verify(
        sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
    )
    first_owner = first.owner_for("mcp", "provider-a", "revision-7")
    second_owner = second.owner_for("mcp", "provider-a", "revision-7")
    assert first.owner_digest(**first_owner) == second.owner_digest(**second_owner)
