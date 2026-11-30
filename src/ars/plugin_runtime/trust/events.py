from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes

from .contracts import TrustContractError, digest_value, validate_event
from .errors import RegistryIntegrityError, SequenceConflict
from .models import EventResult, EventStatus, TrustScope

MAX_REPLAY_LIMIT = 1000


class TrustEventStore:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def replay(
        self,
        scope: TrustScope,
        *,
        owner_tenant_id: str,
        after_seq: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self._check_replay_input(after_seq, limit)
        await self._set_context(scope, owner_tenant_id)
        head = (
            await self.session.execute(
                text(
                    """
                    SELECT trust_seq FROM plugin_trust.scope_heads
                    WHERE scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                    """
                ),
                {
                    "scope_type": scope.scope_type.value,
                    "scope_id": scope.scope_id,
                    "owner_tenant_id": owner_tenant_id,
                },
            )
        ).scalar_one_or_none()
        if head is None:
            if after_seq > 0:
                raise RegistryIntegrityError("22023")
            return []
        rows = list(
            await self.session.execute(
                text(
                    """
                    SELECT trust_seq, payload_source, payload_hash, payload_jcs
                    FROM plugin_trust.events
                    WHERE scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                      AND trust_seq > :after_seq
                    ORDER BY trust_seq LIMIT :limit
                    """
                ),
                {
                    "scope_type": scope.scope_type.value,
                    "scope_id": scope.scope_id,
                    "owner_tenant_id": owner_tenant_id,
                    "after_seq": after_seq,
                    "limit": limit,
                },
            )
        )
        expected = after_seq + 1
        events = []
        for row in rows:
            if row[0] != expected or row[0] > head:
                raise SequenceConflict()
            events.append(self._validated_event(row, scope))
            expected += 1
        coverage_end = min(head, after_seq + limit)
        if (not events and after_seq != head) or (events and cast(int, rows[-1][0]) < coverage_end):
            raise SequenceConflict()
        return events

    @staticmethod
    def _validated_event(row: tuple[Any, ...], scope: TrustScope) -> dict[str, Any]:
        try:
            source = json.loads(row[1])
            event = validate_event(source)
        except (TrustContractError, TypeError, ValueError):
            raise RegistryIntegrityError("XX001") from None
        canonical = canonical_bytes(event)
        if (
            event["scope_type"] != scope.scope_type.value
            or event["scope_id"] != scope.scope_id
            or event["trust_seq"] != row[0]
            or row[2] != digest_value(event)
            or row[3] != canonical
            or row[1] != canonical.decode("utf-8")
        ):
            raise RegistryIntegrityError("XX001")
        return event

    @staticmethod
    def _check_replay_input(after_seq: int, limit: int) -> None:
        if isinstance(after_seq, bool) or after_seq < 0:
            raise ValueError("after_seq must be non-negative")
        if isinstance(limit, bool) or not 1 <= limit <= MAX_REPLAY_LIMIT:
            raise ValueError("limit must be between 1 and 1000")

    async def _set_context(self, scope: TrustScope, owner_tenant_id: str) -> None:
        caller_id = "*" if scope.scope_type.value == "TENANT" else scope.scope_id
        if scope.scope_type.value == "SYSTEM":
            caller_id = "SYSTEM"
        await self.session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": owner_tenant_id},
        )
        await self.session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": caller_id},
        )


class TrustConsumerRepository:
    def __init__(self, session: AsyncSession, consumer_name: str) -> None:
        if not consumer_name:
            raise ValueError("consumer_name must be non-empty")
        self.session = session
        self.consumer_name = consumer_name

    async def deliver(self, event: Mapping[str, Any], *, owner_tenant_id: str) -> EventResult:
        try:
            value = validate_event(dict(event))
        except ValueError:
            return EventResult(EventStatus.INVALID, reason="event contract rejected")
        scope = TrustScope(cast(str, value["scope_type"]), cast(str, value["scope_id"]))
        await self._set_context(scope, owner_tenant_id)
        parameters = {
            "consumer_name": self.consumer_name,
            "scope_type": scope.scope_type.value,
            "scope_id": scope.scope_id,
            "owner_tenant_id": owner_tenant_id,
            "event_id": value["event_id"],
            "trust_seq": value["trust_seq"],
            "payload_hash": digest_value(value),
        }
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.consumer_cursors (
                    consumer_name, scope_type, scope_id, owner_tenant_id
                ) VALUES (
                    :consumer_name, :scope_type, :scope_id, :owner_tenant_id
                ) ON CONFLICT DO NOTHING
                """
            ),
            parameters,
        )
        last = (
            await self.session.execute(
                text(
                    """
                    SELECT last_applied_seq FROM plugin_trust.consumer_cursors
                    WHERE consumer_name = :consumer_name
                      AND scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                    FOR UPDATE
                    """
                ),
                parameters,
            )
        ).scalar_one()
        existing = list(
            await self.session.execute(
                text(
                    """
                    SELECT trust_seq, event_id, payload_hash
                    FROM plugin_trust.consumer_inbox
                    WHERE consumer_name = :consumer_name
                      AND scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                      AND (trust_seq = :trust_seq OR event_id = :event_id)
                    """
                ),
                parameters,
            )
        )
        if any(
            (row[0], row[1], row[2])
            != (value["trust_seq"], value["event_id"], parameters["payload_hash"])
            for row in existing
        ):
            await self._record_conflict(parameters, last, "identity_mismatch")
            return EventResult(EventStatus.INTEGRITY_CONFLICT, last, "identity_mismatch")
        if existing:
            return EventResult(EventStatus.DUPLICATE, last)
        if value["trust_seq"] <= last:
            await self._record_conflict(parameters, last, "inbox_evidence_missing")
            return EventResult(EventStatus.INTEGRITY_CONFLICT, last, "inbox_evidence_missing")
        expected = last + 1
        if value["trust_seq"] > expected:
            await self._record_gap(parameters, expected)
            return EventResult(EventStatus.GAP, expected, "trust sequence gap")
        await self._apply(parameters, expected)
        return EventResult(EventStatus.APPLIED, expected)

    async def _record_gap(self, parameters: dict[str, Any], expected: int) -> None:
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.consumer_gaps (
                    consumer_name, scope_type, scope_id, owner_tenant_id,
                    observed_seq, expected_seq, event_id, payload_hash
                ) VALUES (
                    :consumer_name, :scope_type, :scope_id, :owner_tenant_id,
                    :trust_seq, :expected_seq, :event_id, :payload_hash
                ) ON CONFLICT DO NOTHING
                """
            ),
            parameters | {"expected_seq": expected},
        )

    async def _record_conflict(self, parameters: dict[str, Any], last: int, reason: str) -> None:
        del last
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.consumer_conflicts (
                    consumer_name, scope_type, scope_id, owner_tenant_id,
                    observed_seq, event_id, payload_hash, reason_code
                ) VALUES (
                    :consumer_name, :scope_type, :scope_id, :owner_tenant_id,
                    :trust_seq, :event_id, :payload_hash, :reason
                ) ON CONFLICT DO NOTHING
                """
            ),
            parameters | {"reason": reason},
        )

    async def _apply(self, parameters: dict[str, Any], expected: int) -> None:
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.consumer_inbox (
                    consumer_name, scope_type, scope_id, owner_tenant_id,
                    trust_seq, event_id, payload_hash
                ) VALUES (
                    :consumer_name, :scope_type, :scope_id, :owner_tenant_id,
                    :trust_seq, :event_id, :payload_hash
                )
                """
            ),
            parameters,
        )
        result = await self.session.execute(
            text(
                """
                UPDATE plugin_trust.consumer_cursors SET last_applied_seq = :expected
                WHERE consumer_name = :consumer_name
                  AND scope_type = :scope_type AND scope_id = :scope_id
                  AND owner_tenant_id = :owner_tenant_id
                  AND last_applied_seq = :expected_minus_one
                """
            ),
            parameters | {"expected": expected, "expected_minus_one": expected - 1},
        )
        if cast(CursorResult[Any], result).rowcount != 1:
            raise RegistryIntegrityError("40001")
        await self.session.execute(
            text(
                """
                DELETE FROM plugin_trust.consumer_gaps
                WHERE consumer_name = :consumer_name
                  AND scope_type = :scope_type AND scope_id = :scope_id
                  AND owner_tenant_id = :owner_tenant_id
                  AND observed_seq = :trust_seq
                """
            ),
            parameters,
        )

    async def _set_context(self, scope: TrustScope, owner_tenant_id: str) -> None:
        await TrustEventStore(self.session)._set_context(scope, owner_tenant_id)
