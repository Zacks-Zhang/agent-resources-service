"""版本化签名 key 仓储：追加写、当前 revision 与连续 replay。"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.domain.errors import SigningKeyTransitionInvalid, SigningKeyUnusable
from ars.domains.mcp.domain.keys import (
    KeyEvent,
    KeyState,
    SigningKey,
    assert_transition,
    can_sign,
)

from ._session import (
    datetime_value,
    optional_datetime,
    optional_text,
    plain_transaction,
    text_value,
)
from .key_events import event_hash, replay_events

KEY_COLUMNS = """key_id, key_revision, public_key_jwk, state, not_before, not_after,
    retire_at, revocation_id, revocation_reason, evidence_ref, supersedes_revision"""
QUALIFIED_KEY_COLUMNS = """k.key_id, k.key_revision, k.public_key_jwk, k.state,
    k.not_before, k.not_after, k.retire_at, k.revocation_id, k.revocation_reason,
    k.evidence_ref, k.supersedes_revision"""


class PostgresSigningKeyRepository:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def current_key(self, key_id: str) -> SigningKey | None:
        async with plain_transaction(self._factory) as session:
            return await self._latest(session, key_id)

    async def active_key(self, *, now: datetime) -> SigningKey | None:
        async with plain_transaction(self._factory) as session:
            rows = (
                (
                    await session.execute(
                        text(
                            f"""
                        SELECT {QUALIFIED_KEY_COLUMNS} FROM mcp.signing_keys AS k
                        JOIN (
                            SELECT key_id, max(key_revision) AS current_revision
                            FROM mcp.signing_keys GROUP BY key_id
                        ) AS latest
                          ON latest.key_id = k.key_id
                         AND latest.current_revision = k.key_revision
                        WHERE k.state = 'ACTIVE'
                        ORDER BY k.key_id
                        """
                        )
                    )
                )
                .mappings()
                .all()
            )
        keys = [key_from_row(row) for row in rows]
        if len(keys) <= 1:
            return keys[0] if keys else None
        usable = [
            key
            for key in keys
            if can_sign(
                state=key.state,
                now=now,
                not_before=key.not_before,
                not_after=key.not_after,
                retire_at=key.retire_at,
            )
        ]
        if len(usable) == 1:
            return usable[0]
        if not usable:
            raise SigningKeyUnusable("no ACTIVE signing key is within its signing window")
        raise SigningKeyUnusable("multiple ACTIVE signing keys are within the signing window")

    async def append_key(
        self, key: SigningKey, event: KeyEvent, *, previous: SigningKey | None
    ) -> None:
        async with plain_transaction(self._factory) as session:
            await session.execute(
                text(
                    "SELECT pg_advisory_xact_lock(hashtext('mcp-signing-key'), hashtext(:key_id))"
                ),
                {"key_id": key.key_id},
            )
            latest = await self._latest(session, key.key_id)
            _check_previous(latest, previous)
            assert_transition(previous, key)
            await session.execute(
                text(
                    """
                    INSERT INTO mcp.signing_keys (
                        key_id, key_revision, public_key_jwk, state, not_before, not_after,
                        retire_at, revocation_id, revocation_reason, evidence_ref,
                        supersedes_revision, created_at
                    ) VALUES (
                        :key_id, :key_revision, CAST(:public_key_jwk AS jsonb), :state,
                        :not_before, :not_after, :retire_at, :revocation_id, :revocation_reason,
                        :evidence_ref, :supersedes_revision, clock_timestamp()
                    )
                    """
                ),
                _key_parameters(key),
            )
            await session.execute(
                text(
                    """
                    INSERT INTO mcp.signing_key_events (
                        event_id, key_id, key_revision, state, effective_at,
                        revocation_id, reason, evidence_ref, payload_hash, created_at
                    ) VALUES (
                        :event_id, :key_id, :key_revision, :state, :effective_at,
                        :revocation_id, :reason, :evidence_ref, :payload_hash, clock_timestamp()
                    )
                    """
                ),
                {
                    "event_id": event.event_id,
                    "key_id": event.key_id,
                    "key_revision": event.key_revision,
                    "state": event.state.value,
                    "effective_at": event.effective_at,
                    "revocation_id": event.revocation_id,
                    "reason": event.reason,
                    "evidence_ref": event.evidence_ref,
                    "payload_hash": event_hash(event),
                },
            )

    async def replay(self, key_id: str, *, after_revision: int, limit: int) -> tuple[KeyEvent, ...]:
        async with plain_transaction(self._factory) as session:
            return await replay_events(session, key_id, after_revision=after_revision, limit=limit)

    async def _latest(self, session: AsyncSession, key_id: str) -> SigningKey | None:
        row = (
            (
                await session.execute(
                    text(
                        f"""
                    SELECT {KEY_COLUMNS} FROM mcp.signing_keys
                    WHERE key_id = :key_id ORDER BY key_revision DESC LIMIT 1
                    """
                    ),
                    {"key_id": key_id},
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else key_from_row(row)


def _check_previous(latest: SigningKey | None, previous: SigningKey | None) -> None:
    if (latest is None) != (previous is None):
        raise SigningKeyTransitionInvalid("signing key base changed before append")
    if latest is not None and previous is not None and latest.key_revision != previous.key_revision:
        raise SigningKeyTransitionInvalid("signing key base revision changed")


def _key_parameters(key: SigningKey) -> dict[str, object]:
    return {
        "key_id": key.key_id,
        "key_revision": key.key_revision,
        "public_key_jwk": json.dumps(dict(key.public_key_jwk), sort_keys=True),
        "state": key.state.value,
        "not_before": key.not_before,
        "not_after": key.not_after,
        "retire_at": key.retire_at,
        "revocation_id": key.revocation_id,
        "revocation_reason": key.revocation_reason,
        "evidence_ref": key.evidence_ref,
        "supersedes_revision": key.supersedes_revision,
    }


def key_from_row(row: Mapping[str, object]) -> SigningKey:
    value = _row(row)
    raw = value["public_key_jwk"]
    jwk = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(jwk, dict):
        raise TypeError("public_key_jwk must be a JSON object")
    return SigningKey(
        key_id=text_value(value, "key_id"),
        key_revision=_integer(value, "key_revision"),
        public_key_jwk=jwk,
        state=KeyState(text_value(value, "state")),
        not_before=datetime_value(value, "not_before"),
        not_after=datetime_value(value, "not_after"),
        retire_at=optional_datetime(value, "retire_at"),
        revocation_id=optional_text(value, "revocation_id"),
        revocation_reason=optional_text(value, "revocation_reason"),
        evidence_ref=optional_text(value, "evidence_ref"),
        supersedes_revision=_optional_integer(value, "supersedes_revision"),
    )


def _row(value: object) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise TypeError("key row must be a mapping")
    return value


def _integer(value: Mapping[str, object], name: str) -> int:
    item = value[name]
    if isinstance(item, bool) or not isinstance(item, int):
        raise TypeError(f"{name} must be an integer")
    return item


def _optional_integer(value: Mapping[str, object], name: str) -> int | None:
    item = value[name]
    if item is None:
        return None
    return _integer(value, name)
