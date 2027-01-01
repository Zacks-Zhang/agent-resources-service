from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from mcp.capability.capability_support import NOW, key_pair, make_key

from ars.domains.mcp.application.keys import KeyRegistration, SigningKeyService
from ars.domains.mcp.domain.errors import SigningKeyTransitionInvalid
from ars.domains.mcp.domain.keys import KeyEvent, KeyState, SigningKey


class FakeKeyRepository:
    def __init__(self) -> None:
        self.current: SigningKey | None = None
        self.events: list[KeyEvent] = []

    async def current_key(self, key_id: str) -> SigningKey | None:
        if self.current is not None and self.current.key_id == key_id:
            return self.current
        return None

    async def active_key(self, *, now: datetime) -> SigningKey | None:
        del now
        if self.current is not None and self.current.state is KeyState.ACTIVE:
            return self.current
        return None

    async def append_key(
        self, key: SigningKey, event: KeyEvent, *, previous: SigningKey | None
    ) -> None:
        assert previous is None or previous.key_revision == key.key_revision - 1
        self.current = key
        self.events.append(event)

    async def replay(self, key_id: str, *, after_revision: int, limit: int):
        return tuple(
            event
            for event in self.events
            if event.key_id == key_id and event.key_revision > after_revision
        )[:limit]


class FixedClock:
    def now(self):
        return NOW


def _registration(key_id: str = "key-1", *, retire_at: datetime | None = None) -> KeyRegistration:
    _, public = key_pair()
    return KeyRegistration(
        key_id=key_id,
        public_jwk=dict(public),
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=1),
        retire_at=retire_at,
        evidence_ref="evidence-1",
    )


def _service() -> tuple[SigningKeyService, FakeKeyRepository]:
    repository = FakeKeyRepository()
    return SigningKeyService(keys=repository, clock=FixedClock()), repository


@pytest.mark.asyncio
async def test_register_appends_an_active_key_and_event() -> None:
    service, repository = _service()

    key = await service.register(_registration())

    assert key.state is KeyState.ACTIVE
    assert key.key_revision == 1
    assert repository.current == key
    assert repository.events[0].state is KeyState.ACTIVE
    assert repository.events[0].key_revision == 1
    assert repository.events[0].revocation_id is None


@pytest.mark.asyncio
async def test_register_rejects_an_existing_key_id() -> None:
    service, repository = _service()
    await service.register(_registration())

    with pytest.raises(SigningKeyTransitionInvalid):
        await service.register(_registration())

    assert len(repository.events) == 1


@pytest.mark.asyncio
async def test_retire_bumps_revision_and_records_the_event() -> None:
    service, repository = _service()
    key = await service.register(_registration())

    retired = await service.retire("key-1", reason="rotating", evidence_ref="ticket-1")

    assert retired.state is KeyState.RETIRING
    assert retired.key_revision == key.key_revision + 1
    assert retired.supersedes_revision == 1
    assert retired.retire_at is None
    assert repository.events[-1].state is KeyState.RETIRING
    assert repository.events[-1].key_revision == retired.key_revision


@pytest.mark.asyncio
async def test_retire_preserves_a_scheduled_retirement_window() -> None:
    service, _ = _service()
    scheduled = NOW + timedelta(days=7)
    await service.register(_registration(retire_at=scheduled))

    retired = await service.retire("key-1", reason="rotating", evidence_ref="ticket-1")

    assert retired.retire_at == scheduled


@pytest.mark.asyncio
async def test_revoke_is_terminal_and_keeps_the_evidence() -> None:
    service, repository = _service()
    await service.register(_registration())
    retired = await service.retire("key-1", reason="rotating", evidence_ref="ticket-1")

    revoked = await service.revoke(
        "key-1", reason="compromised", evidence_ref="ticket-2", revocation_id="rev-1"
    )

    assert revoked.state is KeyState.REVOKED
    assert revoked.key_revision == retired.key_revision + 1
    assert revoked.revocation_id == "rev-1"
    assert repository.events[-1].state is KeyState.REVOKED
    assert repository.events[-1].revocation_id == "rev-1"

    with pytest.raises(SigningKeyTransitionInvalid):
        await service.revoke(
            "key-1", reason="again", evidence_ref="ticket-3", revocation_id="rev-2"
        )


@pytest.mark.asyncio
async def test_revoked_key_id_cannot_be_reused() -> None:
    service, repository = _service()
    await service.register(_registration())
    await service.revoke(
        "key-1", reason="compromised", evidence_ref="ticket-2", revocation_id="rev-1"
    )
    events_before = len(repository.events)

    with pytest.raises(SigningKeyTransitionInvalid):
        await service.register(_registration())

    assert len(repository.events) == events_before


@pytest.mark.asyncio
async def test_unknown_key_cannot_be_retired_or_revoked() -> None:
    service, _ = _service()

    with pytest.raises(SigningKeyTransitionInvalid):
        await service.retire("missing", reason="rotating", evidence_ref="ticket-1")
    with pytest.raises(SigningKeyTransitionInvalid):
        await service.revoke(
            "missing", reason="compromised", evidence_ref="ticket-2", revocation_id="rev-1"
        )


def test_public_key_shape_matches_the_domain_contract() -> None:
    key = make_key()

    assert set(key.public_key_jwk) == {"crv", "kty", "x"}
