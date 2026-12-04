from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .models import (
    AtomicHeadRegistry,
    DrainResult,
    DrainStatus,
    HeadDescriptor,
    RevisionEnvelope,
    RevisionUnavailable,
)


@dataclass(slots=True)
class _RevisionRecord[PayloadT]:
    envelope: RevisionEnvelope[PayloadT]
    leases: int = 0
    revoked: bool = False
    drain_event: asyncio.Event = field(default_factory=asyncio.Event)
    revocation_event: asyncio.Event = field(default_factory=asyncio.Event)


class RevisionLease[PayloadT]:
    def __init__(
        self,
        router: RevisionRouter[PayloadT],
        plugin_id: str,
        record: _RevisionRecord[PayloadT],
    ) -> None:
        self._router = router
        self._plugin_id = plugin_id
        self._record = record
        self._released = False

    @property
    def revision_id(self) -> int:
        return self._record.envelope.revision_id

    @property
    def artifact_digest(self) -> str:
        return self._record.envelope.artifact_digest

    @property
    def payload(self) -> PayloadT:
        return self._record.envelope.payload

    @property
    def trust(self):
        return self._record.envelope.trust

    @property
    def released(self) -> bool:
        return self._released

    async def ensure_current(self) -> None:
        if self._released or self._record.revoked:
            raise RevisionUnavailable("revoked")
        head = await self._router.registry.head(self._plugin_id)
        if head is None or head.revision_id != self.revision_id:
            raise RevisionUnavailable("not_current")

    async def ensure_usable(self) -> None:
        if self._released or self._record.revoked:
            raise RevisionUnavailable("revoked")

    async def revocation_wait(self) -> None:
        await self._record.revocation_event.wait()

    async def release(self) -> None:
        if not self._released:
            self._released = True
            await self._router._release(self._record)


class RevisionRouter[PayloadT]:
    """Local immutable heads synchronized with a shared desired-head CAS."""

    def __init__(
        self,
        registry: AtomicHeadRegistry,
    ) -> None:
        self.registry = registry
        self._heads: dict[str, int] = {}
        self._revisions: dict[str, dict[int, _RevisionRecord[PayloadT]]] = {}
        self._lock = asyncio.Lock()

    async def stage_verified(
        self,
        plugin_id: str,
        envelope: RevisionEnvelope[PayloadT],
    ) -> None:
        async with self._lock:
            records = self._revisions.setdefault(plugin_id, {})
            if envelope.revision_id in records:
                raise RevisionUnavailable("duplicate")
            current_id = self._heads.get(plugin_id)
            if current_id is not None and envelope.revision_id <= current_id:
                raise RevisionUnavailable("non_monotonic")
            records[envelope.revision_id] = _RevisionRecord(envelope)

    async def activate_if_desired(self, plugin_id: str, revision_id: int) -> None:
        desired = await self.registry.head(plugin_id)
        async with self._lock:
            record = self._revisions.get(plugin_id, {}).get(revision_id)
            if record is None:
                raise RevisionUnavailable("not_loaded")
            if record.revoked:
                raise RevisionUnavailable("revoked")
            if desired != HeadDescriptor(revision_id, record.envelope.artifact_digest):
                self._revisions[plugin_id].pop(revision_id, None)
                raise RevisionUnavailable("desired_head_mismatch")
            current_id = self._heads.get(plugin_id)
            if current_id is not None and revision_id < current_id:
                self._revisions[plugin_id].pop(revision_id, None)
                raise RevisionUnavailable("non_monotonic")
            self._heads[plugin_id] = revision_id

    async def install_verified(
        self,
        plugin_id: str,
        envelope: RevisionEnvelope[PayloadT],
    ) -> None:
        await self.stage_verified(plugin_id, envelope)
        await self.activate_if_desired(plugin_id, envelope.revision_id)

    async def discard_staged(self, plugin_id: str, revision_id: int) -> None:
        async with self._lock:
            if self._heads.get(plugin_id) != revision_id:
                self._revisions.get(plugin_id, {}).pop(revision_id, None)

    async def acquire(self, plugin_id: str) -> RevisionLease[PayloadT]:
        async with self._lock:
            desired = await self.registry.head(plugin_id)
            if desired is None:
                raise RevisionUnavailable("not_loaded")
            current_id = self._heads.get(plugin_id)
            if current_id is None or desired.revision_id != current_id:
                raise RevisionUnavailable("not_loaded")
            record = self._revisions[plugin_id][current_id]
            if record.revoked or record.envelope.artifact_digest != desired.artifact_digest:
                raise RevisionUnavailable("revoked_or_stale")
            record.leases += 1
            record.drain_event.clear()
            return RevisionLease(self, plugin_id, record)

    async def _release(self, record: _RevisionRecord[PayloadT]) -> None:
        async with self._lock:
            record.leases -= 1
            if record.leases == 0:
                record.drain_event.set()

    async def revoke(self, plugin_id: str) -> int | None:
        async with self._lock:
            revision_id = self._heads.get(plugin_id)
            if revision_id is None:
                return None
            record = self._revisions.get(plugin_id, {}).get(revision_id)
            if record is None:
                return None
            record.revoked = True
            record.revocation_event.set()
        return revision_id

    async def revoke_revision(self, plugin_id: str, revision_id: int) -> bool:
        async with self._lock:
            record = self._revisions.get(plugin_id, {}).get(revision_id)
            if record is None:
                return False
            record.revoked = True
            record.revocation_event.set()
            return True

    async def drain(
        self,
        plugin_id: str,
        revision_id: int,
        *,
        timeout_seconds: float,
    ) -> DrainResult:
        async with self._lock:
            record = self._revisions.get(plugin_id, {}).get(revision_id)
            if record is None or self._heads.get(plugin_id) == revision_id:
                remaining = 0 if record is None else record.leases
                return DrainResult(DrainStatus.OUTCOME_UNKNOWN, revision_id, remaining)
            if record.leases == 0:
                self._retire(plugin_id, revision_id, record)
                return DrainResult(DrainStatus.COMPLETED, revision_id, 0)
        try:
            async with asyncio.timeout(timeout_seconds):
                await record.drain_event.wait()
        except TimeoutError:
            return DrainResult(DrainStatus.OUTCOME_UNKNOWN, revision_id, record.leases)
        async with self._lock:
            self._retire(plugin_id, revision_id, record)
            return DrainResult(DrainStatus.COMPLETED, revision_id, 0)

    def _retire(
        self,
        plugin_id: str,
        revision_id: int,
        record: _RevisionRecord[PayloadT],
    ) -> None:
        self._revisions[plugin_id].pop(revision_id, None)
