from __future__ import annotations

from datetime import UTC, datetime

import pytest
from integration.kernel.identity.identity_steps import (
    BddFactSource,
    _signed_fixture,
    _verify_signed,
)
from integration.kernel.identity.runtime import IdentityScope
from integration.kernel.identity.support import seed_identity
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.identity.errors import IdentityVerificationError
from ars.kernel.identity.models import VerifiedActor


@pytest.mark.asyncio
async def test_verified_actor_digest_failure_is_fixed_claims_rejection(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    now = datetime.now(UTC)
    fixture = _signed_fixture(seed, now, jti="sentinel-digest-failure")

    def fail_digest(_: VerifiedActor) -> str:
        raise ValueError("unrepresentable actor context")

    monkeypatch.setattr(
        VerifiedActor,
        "actor_context_digest",
        property(fail_digest),
    )
    with pytest.raises(IdentityVerificationError) as caught:
        await _verify_signed(
            fixture,
            BddFactSource.from_fixture(fixture),
            fixture.token(),
            now,
            "digest-failure",
        )
    assert caught.value.reason == "claims_invalid"
    assert caught.value.__cause__ is None
