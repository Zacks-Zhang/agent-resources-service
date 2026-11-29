from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import cast

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ._models import (
    CONTRACT_SCHEMA_VERSION,
    DOMAIN,
    FenceDecision,
    FenceRejected,
    FenceRequirement,
    FenceSnapshot,
    FenceUnavailable,
)
from ._snapshot import seal_snapshot_payload, snapshot_from_payload

__all__ = [
    "CONTRACT_SCHEMA_VERSION",
    "DOMAIN",
    "FenceDecision",
    "FenceRejected",
    "FenceRequirement",
    "FenceSnapshot",
    "FenceUnavailable",
    "IdentityFenceRepository",
    "seal_snapshot_payload",
    "snapshot_from_payload",
]


def _decision_from_raw(
    raw: object,
    requirement: FenceRequirement,
    *,
    now: datetime | None,
) -> FenceDecision:
    if not isinstance(raw, dict):
        raise FenceUnavailable() from None
    try:
        payload = cast(Mapping[str, object], raw)
        if "snapshot_digest" not in payload:
            payload = seal_snapshot_payload(payload)
        return FenceDecision(snapshot_from_payload(payload, requirement, now=now))
    except (FenceRejected, FenceUnavailable):
        raise
    except (TypeError, ValueError):
        raise FenceUnavailable() from None


class IdentityFenceRepository:
    """Read sealed primary snapshots; fresh reads require a separate session factory."""

    def __init__(
        self,
        session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._session = session
        self._session_factory = session_factory

    async def _read(
        self,
        session: AsyncSession,
        requirement: FenceRequirement,
        *,
        now: datetime | None,
        fresh: bool,
    ) -> FenceDecision:
        try:
            value = await session.scalar(
                text(
                    "SELECT identity.get_current_snapshot("
                    ":tenant_id, :caller_id, :client_id, "
                    "CAST(:delegation_grant_refs AS text[]))"
                ),
                {
                    "tenant_id": requirement.caller.tenant_id,
                    "caller_id": requirement.caller.caller_id,
                    "client_id": requirement.caller.client_id,
                    "delegation_grant_refs": [
                        entry.grant_ref for entry in requirement.actor_context.delegation_chain
                    ],
                },
            )
        except DBAPIError:
            raise FenceUnavailable() from None
        return _decision_from_raw(value, requirement, now=now)

    async def get_current(
        self, requirement: FenceRequirement, *, now: datetime | None = None
    ) -> FenceDecision:
        return await self._read(self._session, requirement, now=now, fresh=False)

    async def fresh_second_read(
        self, requirement: FenceRequirement, previous: FenceDecision, *, now: datetime | None = None
    ) -> FenceDecision:
        if self._session_factory is None:
            raise FenceUnavailable() from None
        try:
            async with self._session_factory() as session, session.begin():
                await session.execute(
                    text(
                        "SELECT set_config('app.tenant_id', :tenant_id, true), "
                        "set_config('app.caller_id', :caller_id, true)"
                    ),
                    {
                        "tenant_id": requirement.caller.tenant_id,
                        "caller_id": requirement.caller.caller_id,
                    },
                )
                current = await self._read(session, requirement, now=now, fresh=True)
        except (FenceRejected, FenceUnavailable):
            raise
        except Exception:
            raise FenceUnavailable() from None
        if current.snapshot.fence_epoch < previous.snapshot.fence_epoch:
            raise FenceUnavailable() from None
        return current
