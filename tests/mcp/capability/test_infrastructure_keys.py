"""签名 key 仓储与事件消费者：同事务 outbox、连续 replay、持久 cursor。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta, timezone
from typing import cast

import pytest
from mcp.capability.capability_support import NOW, make_key
from sqlalchemy import text

from ars.domains.mcp.domain.errors import (
    KeyEventGap,
    SigningKeyTransitionInvalid,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.keys import KeyEvent, KeyState, SigningKey
from ars.domains.mcp.infrastructure import (
    PostgresSigningKeyRepository,
    SigningKeyEventConsumer,
)
from ars.domains.mcp.infrastructure.key_events import event_from_row, event_hash
from ars.domains.mcp.infrastructure.key_repository import key_from_row

SECOND_REVISION = 2


@pytest.fixture
def repository(mcp_postgres):
    return PostgresSigningKeyRepository(mcp_postgres.app_factory)


def event(revision: int, state: KeyState = KeyState.ACTIVE) -> KeyEvent:
    return KeyEvent(
        event_id=f"event-{revision}",
        key_id="key-1",
        key_revision=revision,
        state=state,
        effective_at=NOW,
        revocation_id="rev-1" if state is KeyState.REVOKED else None,
        reason=(
            "registered"
            if state is KeyState.ACTIVE
            else "compromised"
            if state is KeyState.REVOKED
            else "retiring"
        ),
        evidence_ref="evidence-1",
    )


@pytest.mark.asyncio
async def test_append_key_writes_key_and_event_in_one_transaction(
    clean_mcp, repository, mcp_postgres
) -> None:
    key = make_key()
    await repository.append_key(key, event(1), previous=None)
    assert await repository.current_key("key-1") == key
    assert await repository.active_key() == key
    async with mcp_postgres.app_factory() as session:
        count = await session.scalar(text("SELECT count(*) FROM mcp.signing_key_events"))
    assert count == 1


@pytest.mark.asyncio
async def test_second_revision_retires_key_and_replay_is_contiguous(clean_mcp, repository) -> None:
    first = make_key()
    await repository.append_key(first, event(1), previous=None)
    second = SigningKey(
        key_id="key-1",
        key_revision=2,
        public_key_jwk=dict(first.public_key_jwk),
        state=KeyState.RETIRING,
        not_before=NOW,
        not_after=NOW + timedelta(days=1),
        retire_at=NOW + timedelta(hours=1),
        supersedes_revision=1,
    )
    await repository.append_key(second, event(2, KeyState.RETIRING), previous=first)
    current = await repository.current_key("key-1")
    assert current is not None and current.key_revision == SECOND_REVISION
    assert await repository.active_key() is None
    events = await repository.replay("key-1", after_revision=0, limit=10)
    assert [item.key_revision for item in events] == [1, 2]
    assert await repository.replay("key-1", after_revision=2, limit=10) == ()


@pytest.mark.asyncio
async def test_append_with_stale_base_is_rejected(clean_mcp, repository) -> None:
    first = make_key()
    await repository.append_key(first, event(1), previous=None)
    second = SigningKey(
        key_id="key-1",
        key_revision=2,
        public_key_jwk=dict(first.public_key_jwk),
        state=KeyState.RETIRING,
        not_before=NOW,
        not_after=NOW + timedelta(days=1),
        retire_at=NOW + timedelta(hours=1),
        supersedes_revision=1,
    )
    await repository.append_key(second, event(2, KeyState.RETIRING), previous=first)
    third = SigningKey(
        key_id="key-1",
        key_revision=3,
        public_key_jwk=dict(first.public_key_jwk),
        state=KeyState.REVOKED,
        not_before=NOW,
        not_after=NOW + timedelta(days=1),
        revocation_id="rev-1",
        revocation_reason="compromised",
        supersedes_revision=2,
    )
    with pytest.raises(SigningKeyTransitionInvalid):
        await repository.append_key(third, event(3, KeyState.REVOKED), previous=first)


@pytest.mark.asyncio
async def test_first_revision_must_be_one(clean_mcp, repository) -> None:
    key = make_key()
    key = SigningKey(
        key_id="key-1",
        key_revision=2,
        public_key_jwk=dict(key.public_key_jwk),
        state=KeyState.ACTIVE,
        not_before=NOW,
        not_after=NOW + timedelta(days=1),
    )
    with pytest.raises(SigningKeyTransitionInvalid):
        await repository.append_key(key, event(2), previous=None)


@pytest.mark.asyncio
async def test_replay_gap_fails_closed(clean_mcp, repository, mcp_postgres) -> None:
    key = make_key()
    await repository.append_key(key, event(1), previous=None)
    async with mcp_postgres.app_factory() as session, session.begin():
        await session.execute(
            text(
                """
                INSERT INTO mcp.signing_keys (
                    key_id, key_revision, public_key_jwk, state, not_before,
                    not_after, created_at
                ) VALUES (
                    'key-gap', 2, CAST(:jwk AS jsonb), 'ACTIVE',
                    :not_before, :not_after, now()
                )
                """
            ),
            {
                "jwk": '{"crv":"Ed25519","kty":"OKP","x":"YWJj"}',
                "not_before": NOW,
                "not_after": NOW + timedelta(days=1),
            },
        )
        await session.execute(
            text(
                """
                INSERT INTO mcp.signing_key_events (
                    event_id, key_id, key_revision, state, effective_at, reason,
                    evidence_ref, payload_hash, created_at
                ) VALUES ('event-gap', 'key-gap', 2, 'ACTIVE', :effective_at, 'r', 'e',
                          :payload_hash, now())
                """
            ),
            {
                "effective_at": NOW,
                "payload_hash": "sha256:" + "0" * 64,
            },
        )
    with pytest.raises(KeyEventGap):
        await repository.replay("key-gap", after_revision=0, limit=10)


@pytest.mark.asyncio
async def test_replay_rejects_tampered_event_hash(clean_mcp, repository, mcp_postgres) -> None:
    await repository.append_key(make_key(), event(1), previous=None)
    async with mcp_postgres.app_factory() as session, session.begin():
        await session.execute(
            text("UPDATE mcp.signing_key_events SET payload_hash = :value"),
            {"value": "sha256:" + "1" * 64},
        )
    with pytest.raises(SigningKeyUnusable):
        await repository.replay("key-1", after_revision=0, limit=10)


@pytest.mark.asyncio
async def test_replay_input_validation(clean_mcp, repository) -> None:
    with pytest.raises(ValueError):
        await repository.replay("key-1", after_revision=-1, limit=10)
    with pytest.raises(ValueError):
        await repository.replay("key-1", after_revision=0, limit=0)
    with pytest.raises(ValueError):
        await repository.replay("key-1", after_revision=0, limit=1001)


@pytest.mark.asyncio
async def test_consumer_applies_duplicate_and_late_events(clean_mcp, mcp_postgres) -> None:
    consumer = SigningKeyEventConsumer(mcp_postgres.app_factory, "consumer-1")
    first = await consumer.deliver(event(1))
    assert first.status == "applied" and first.last_revision == 1
    duplicate = await consumer.deliver(event(1))
    assert duplicate.status == "duplicate" and duplicate.last_revision == 1
    second = await consumer.deliver(event(2, KeyState.RETIRING))
    assert second.status == "applied" and second.last_revision == SECOND_REVISION
    late = await consumer.deliver(event(1))
    assert late.status == "late" and late.last_revision == SECOND_REVISION
    reopened = SigningKeyEventConsumer(mcp_postgres.app_factory, "consumer-1")
    persisted = await reopened.deliver(event(2, KeyState.RETIRING))
    assert persisted.status == "duplicate" and persisted.last_revision == SECOND_REVISION


@pytest.mark.asyncio
async def test_consumer_gap_does_not_advance_cursor(clean_mcp, mcp_postgres) -> None:
    consumer = SigningKeyEventConsumer(mcp_postgres.app_factory, "consumer-gap")
    with pytest.raises(KeyEventGap):
        await consumer.deliver(event(2))
    reopened = SigningKeyEventConsumer(mcp_postgres.app_factory, "consumer-gap")
    recovered = await reopened.deliver(event(1))
    assert recovered.status == "applied" and recovered.last_revision == 1


def test_consumer_requires_a_name(mcp_postgres) -> None:
    with pytest.raises(ValueError):
        SigningKeyEventConsumer(mcp_postgres.app_factory, "")


def test_row_helpers_reject_malformed_values() -> None:
    with pytest.raises(TypeError):
        key_from_row(cast(Mapping[str, object], object()))
    with pytest.raises(TypeError):
        event_from_row(cast(Mapping[str, object], object()))


def test_event_hash_normalizes_timezone_to_utc() -> None:
    utc_event = KeyEvent(
        event_id="event-1",
        key_id="key-1",
        key_revision=1,
        state=KeyState.ACTIVE,
        effective_at=NOW,
        revocation_id=None,
        reason="registered",
        evidence_ref="test",
    )
    offset_event = replace(utc_event, effective_at=NOW.astimezone(timezone(timedelta(hours=8))))
    assert event_hash(utc_event) == event_hash(offset_event)
    with pytest.raises(TypeError):
        key_from_row(
            {
                "key_id": "key-1",
                "key_revision": True,
                "public_key_jwk": "{}",
                "state": "ACTIVE",
                "not_before": NOW,
                "not_after": NOW,
                "retire_at": None,
                "revocation_id": None,
                "revocation_reason": None,
                "evidence_ref": None,
                "supersedes_revision": None,
            }
        )
    with pytest.raises(TypeError):
        key_from_row(
            {
                "key_id": "key-1",
                "key_revision": 1,
                "public_key_jwk": "[]",
                "state": "ACTIVE",
                "not_before": NOW,
                "not_after": NOW,
                "retire_at": None,
                "revocation_id": None,
                "revocation_reason": None,
                "evidence_ref": None,
                "supersedes_revision": None,
            }
        )
    with pytest.raises(TypeError):
        event_from_row(
            {
                "event_id": "event-1",
                "key_id": "key-1",
                "key_revision": True,
                "state": "ACTIVE",
                "effective_at": NOW,
                "revocation_id": None,
                "reason": "registered",
                "evidence_ref": "evidence-1",
            }
        )
