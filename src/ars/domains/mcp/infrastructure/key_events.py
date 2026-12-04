"""签名 key 事件：规范化 payload、连续 replay 与持久 consumer cursor。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC
from typing import Literal, NamedTuple

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.domain.errors import KeyEventGap, SigningKeyUnusable
from ars.domains.mcp.domain.identity import digest_payload
from ars.domains.mcp.domain.keys import KeyEvent, KeyState

from ._session import (
    datetime_value,
    optional_text,
    plain_transaction,
    text_value,
)

MAX_REPLAY_LIMIT = 1000


class EventDelivery(NamedTuple):
    status: Literal["applied", "duplicate", "late"]
    last_revision: int


def event_payload(event: KeyEvent) -> dict[str, object]:
    return {
        "event_id": event.event_id,
        "key_id": event.key_id,
        "key_revision": event.key_revision,
        "state": event.state.value,
        "effective_at": event.effective_at.astimezone(UTC).isoformat(),
        "revocation_id": event.revocation_id,
        "reason": event.reason,
        "evidence_ref": event.evidence_ref,
    }


def event_hash(event: KeyEvent) -> str:
    return digest_payload(event_payload(event))


def event_from_row(row: Mapping[str, object]) -> KeyEvent:
    value = _mapping(row)
    return KeyEvent(
        event_id=text_value(value, "event_id"),
        key_id=text_value(value, "key_id"),
        key_revision=_revision(value, "key_revision"),
        state=KeyState(text_value(value, "state")),
        effective_at=datetime_value(value, "effective_at"),
        revocation_id=optional_text(value, "revocation_id"),
        reason=text_value(value, "reason"),
        evidence_ref=text_value(value, "evidence_ref"),
    )


def _mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise TypeError("event row must be a mapping")
    return value


def _revision(value: Mapping[str, object], name: str) -> int:
    item = value[name]
    if isinstance(item, bool) or not isinstance(item, int):
        raise TypeError(f"{name} must be an integer")
    return item


def verify_event_hash(event: KeyEvent, payload_hash: str) -> None:
    if payload_hash != event_hash(event):
        raise SigningKeyUnusable("signing key event payload hash does not match")


async def replay_events(
    session: AsyncSession, key_id: str, *, after_revision: int, limit: int
) -> tuple[KeyEvent, ...]:
    """按连续 revision 读取事件；任何缺口都 fail-closed。"""

    _check_replay_input(after_revision, limit)
    rows = (
        await session.execute(
            text(
                """
                SELECT event_id, key_id, key_revision, state, effective_at,
                       revocation_id, reason, evidence_ref, payload_hash
                FROM mcp.signing_key_events
                WHERE key_id = :key_id AND key_revision > :after_revision
                ORDER BY key_revision LIMIT :limit
                """
            ),
            {"key_id": key_id, "after_revision": after_revision, "limit": limit},
        )
    ).mappings()
    events = []
    expected = after_revision + 1
    for row in rows:
        if row["key_revision"] != expected:
            raise KeyEventGap(f"signing key event revision {expected} is missing")
        event = event_from_row(row)
        verify_event_hash(event, text_value(row, "payload_hash"))
        events.append(event)
        expected += 1
    maximum = await session.scalar(
        text("SELECT max(key_revision) FROM mcp.signing_keys WHERE key_id = :key_id"),
        {"key_id": key_id},
    )
    if maximum is None:
        return tuple(events)
    if not events and after_revision < maximum:
        raise KeyEventGap("signing key events are missing before the current revision")
    if events and events[-1].key_revision < min(maximum, after_revision + limit):
        raise KeyEventGap("signing key event replay stopped before the current revision")
    return tuple(events)


def _check_replay_input(after_revision: int, limit: int) -> None:
    if isinstance(after_revision, bool) or after_revision < 0:
        raise ValueError("after_revision must be a non-negative integer")
    if isinstance(limit, bool) or not 1 <= limit <= MAX_REPLAY_LIMIT:
        raise ValueError("limit must be between 1 and 1000")


class SigningKeyEventConsumer:
    """单 consumer 的持久 cursor：重复/迟到忽略，缺口不推进。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession], consumer_name: str) -> None:
        if not consumer_name:
            raise ValueError("consumer_name must be non-empty")
        self._factory = factory
        self.consumer_name = consumer_name

    async def deliver(self, event: KeyEvent) -> EventDelivery:
        async with plain_transaction(self._factory) as session:
            parameters = {"consumer_name": self.consumer_name, "key_id": event.key_id}
            await session.execute(
                text(
                    """
                    INSERT INTO mcp.signing_key_event_cursors (
                        consumer_name, key_id, last_revision, last_event_id, updated_at
                    ) VALUES (:consumer_name, :key_id, 0, NULL, clock_timestamp())
                    ON CONFLICT DO NOTHING
                    """
                ),
                parameters,
            )
            row = (
                (
                    await session.execute(
                        text(
                            """
                        SELECT last_revision, last_event_id FROM mcp.signing_key_event_cursors
                        WHERE consumer_name = :consumer_name AND key_id = :key_id
                        FOR UPDATE
                        """
                        ),
                        parameters,
                    )
                )
                .mappings()
                .one()
            )
            last = _revision(row, "last_revision")
            if event.key_revision <= last:
                if event.key_revision == last and event.event_id == row["last_event_id"]:
                    return EventDelivery("duplicate", last)
                return EventDelivery("late", last)
            if event.key_revision > last + 1:
                raise KeyEventGap("signing key event sequence has a gap")
            await advance_cursor(
                session,
                parameters
                | {
                    "revision": event.key_revision,
                    "event_id": event.event_id,
                    "last_revision": last,
                },
            )
            return EventDelivery("applied", event.key_revision)


async def advance_cursor(session: AsyncSession, parameters: Mapping[str, object]) -> None:
    updated = await session.execute(
        text(
            """
            UPDATE mcp.signing_key_event_cursors
            SET last_revision = :revision, last_event_id = :event_id,
                updated_at = clock_timestamp()
            WHERE consumer_name = :consumer_name AND key_id = :key_id
              AND last_revision = :last_revision
            """
        ),
        parameters,
    )
    if getattr(updated, "rowcount", 0) != 1:
        raise KeyEventGap("signing key consumer cursor moved concurrently")
