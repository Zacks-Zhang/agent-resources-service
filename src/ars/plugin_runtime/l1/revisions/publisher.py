from __future__ import annotations

from dataclasses import replace

from .models import (
    AtomicHeadRegistry,
    HeadDescriptor,
    PublishResult,
    PublishStatus,
    RevisionEnvelope,
    RevisionUnavailable,
    TrustGateway,
    utc_now,
)
from .router import RevisionRouter


class RevisionPublisher[PayloadT]:
    """Recheck current trust, then publish one expected-head CAS winner."""

    def __init__(
        self,
        *,
        registry: AtomicHeadRegistry,
        router: RevisionRouter[PayloadT],
        trust_gateway: TrustGateway,
    ) -> None:
        self.registry = registry
        self.router = router
        self.trust_gateway = trust_gateway

    async def publish(
        self,
        *,
        plugin_id: str,
        tenant_id: str,
        caller_id: str,
        envelope: RevisionEnvelope[PayloadT],
        expected_head: int | None,
    ) -> PublishResult:
        current = await self.registry.head(plugin_id)
        current_id = None if current is None else current.revision_id
        status = PublishStatus.PUBLISHED
        if current_id != expected_head:
            status = PublishStatus.CONFLICT
        elif current is not None and envelope.revision_id <= current.revision_id:
            status = PublishStatus.NON_MONOTONIC
        else:
            status = await self._publish_candidate(
                plugin_id=plugin_id,
                tenant_id=tenant_id,
                caller_id=caller_id,
                envelope=envelope,
                expected_head=expected_head,
            )
        latest = await self.registry.head(plugin_id)
        if latest is not None:
            current_id = latest.revision_id
        return PublishResult(status, envelope.revision_id, current_id)

    async def _publish_candidate(
        self,
        *,
        plugin_id: str,
        tenant_id: str,
        caller_id: str,
        envelope: RevisionEnvelope[PayloadT],
        expected_head: int | None,
    ) -> PublishStatus:
        try:
            trust = await self.trust_gateway.check(
                plugin_id=plugin_id,
                artifact_digest=envelope.artifact_digest,
                tenant_id=tenant_id,
                caller_id=caller_id,
            )
        except Exception:
            return PublishStatus.TRUST_DENIED
        if not trust.current(utc_now()):
            return PublishStatus.TRUST_DENIED
        next_envelope = replace(envelope, trust=trust)
        next_head = HeadDescriptor(envelope.revision_id, envelope.artifact_digest)
        try:
            await self.router.stage_verified(plugin_id, next_envelope)
        except RevisionUnavailable:
            return PublishStatus.NOT_LOADED
        if not await self.registry.compare_and_swap(plugin_id, expected_head, next_head):
            await self.router.discard_staged(plugin_id, envelope.revision_id)
            return PublishStatus.CONFLICT
        try:
            await self.router.activate_if_desired(plugin_id, envelope.revision_id)
        except RevisionUnavailable:
            return PublishStatus.NOT_LOADED
        return PublishStatus.PUBLISHED
