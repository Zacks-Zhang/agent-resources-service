from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from ars.plugin_runtime.l1.revisions import (
    DrainStatus,
    HeadDescriptor,
    InMemoryAtomicHeadRegistry,
    PublishStatus,
    RevisionEnvelope,
    RevisionPublisher,
    RevisionRouter,
    RevisionUnavailable,
    TrustEvidence,
)
from ars.plugin_runtime.trust import DecisionCode, TrustDecision

_TRUST_VIEW_REVISION = 7
_SECOND_REVISION = 2
_THIRD_REVISION = 3


def trust(
    *,
    allowed: bool = True,
    expires_in: int = 60,
    checked_ago: int = 0,
) -> TrustEvidence:
    decision = (
        TrustDecision.trusted(("anchor",))
        if allowed
        else TrustDecision.denied(DecisionCode.ARTIFACT_REVOKED, "revoked")
    )
    now = datetime.now(UTC)
    checked_at = now - timedelta(seconds=checked_ago)
    return TrustEvidence(
        decision,
        7,
        checked_at,
        checked_at + timedelta(seconds=expires_in),
    )


class Gateway:
    def __init__(self, evidence: TrustEvidence) -> None:
        self.evidence = evidence
        self.calls = 0

    async def check(self, **kwargs):
        del kwargs
        self.calls += 1
        return self.evidence


class RejectingRouter(RevisionRouter[str]):
    async def stage_verified(self, plugin_id: str, envelope: RevisionEnvelope[str]) -> None:
        del plugin_id, envelope
        raise RevisionUnavailable("load_failed")


class MutableRegistry:
    def __init__(self, descriptor: HeadDescriptor | None = None) -> None:
        self.descriptor = descriptor

    async def head(self, plugin_id: str):
        del plugin_id
        return self.descriptor

    async def compare_and_swap(
        self,
        plugin_id: str,
        expected_revision: int | None,
        next_head: HeadDescriptor,
    ) -> bool:
        del plugin_id
        current = None if self.descriptor is None else self.descriptor.revision_id
        if current != expected_revision:
            return False
        self.descriptor = next_head
        return True


class LosingRegistry(MutableRegistry):
    async def compare_and_swap(
        self,
        plugin_id: str,
        expected_revision: int | None,
        next_head: HeadDescriptor,
    ) -> bool:
        del plugin_id, expected_revision, next_head
        return False


class ActivationFailureRouter(RevisionRouter[str]):
    async def activate_if_desired(self, plugin_id: str, revision_id: int) -> None:
        del plugin_id, revision_id
        raise RevisionUnavailable("activation_failed")


def envelope(revision_id: int, marker: str = "payload") -> RevisionEnvelope[str]:
    return RevisionEnvelope(
        revision_id=revision_id,
        artifact_digest=f"sha256:{revision_id:064x}",
        payload=f"{marker}-{revision_id}",
        trust=trust(),
    )


@pytest.mark.asyncio
async def test_publish_is_expected_head_cas_and_old_lease_drains() -> None:
    registry = InMemoryAtomicHeadRegistry()
    first_router = RevisionRouter[str](registry)
    second_router = RevisionRouter[str](registry)
    gateway = Gateway(trust())
    publisher = RevisionPublisher(registry=registry, router=first_router, trust_gateway=gateway)
    initial = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    assert initial.status is PublishStatus.PUBLISHED
    assert initial.previous_head is None
    lease = await first_router.acquire("plugin")
    assert lease.payload == "payload-1"
    assert lease.artifact_digest.startswith("sha256:")
    assert lease.trust.trust_view_revision == _TRUST_VIEW_REVISION
    published = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(2),
        expected_head=1,
    )
    assert published.status is PublishStatus.PUBLISHED
    assert published.previous_head == 1
    with pytest.raises(RevisionUnavailable):
        await lease.ensure_current()
    with pytest.raises(RevisionUnavailable):
        await second_router.acquire("plugin")
    timed_out = await first_router.drain("plugin", 1, timeout_seconds=0.01)
    assert timed_out.status is DrainStatus.OUTCOME_UNKNOWN
    await lease.release()
    drained = await first_router.drain("plugin", 1, timeout_seconds=0.1)
    assert drained.status is DrainStatus.COMPLETED
    await lease.release()
    current = await first_router.acquire("plugin")
    assert current.revision_id == _SECOND_REVISION
    await current.release()


@pytest.mark.asyncio
async def test_failed_publish_preserves_old_head_and_concurrent_cas_has_one_winner() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    gateway = Gateway(trust())
    publisher = RevisionPublisher(registry=registry, router=router, trust_gateway=gateway)
    await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    duplicate = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=1,
    )
    assert duplicate.status is PublishStatus.NON_MONOTONIC
    assert duplicate.previous_head == 1
    wrong_head = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(2),
        expected_head=None,
    )
    assert wrong_head.status is PublishStatus.CONFLICT
    assert wrong_head.previous_head == 1
    gateway.evidence = trust(allowed=False)
    denied = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(2),
        expected_head=1,
    )
    assert denied.status is PublishStatus.TRUST_DENIED
    assert denied.previous_head == 1
    guarded_head = await registry.head("plugin")
    assert guarded_head is not None
    assert guarded_head.revision_id == 1
    gateway.evidence = trust(expires_in=1, checked_ago=2)
    stale = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(2),
        expected_head=1,
    )
    assert stale.status is PublishStatus.TRUST_DENIED
    assert stale.previous_head == 1
    gateway.evidence = trust()
    left, right = await asyncio.gather(
        publisher.publish(
            plugin_id="plugin",
            tenant_id="tenant",
            caller_id="caller",
            envelope=envelope(2),
            expected_head=1,
        ),
        publisher.publish(
            plugin_id="plugin",
            tenant_id="tenant",
            caller_id="caller",
            envelope=envelope(3),
            expected_head=1,
        ),
    )
    assert sorted((left.status, right.status)) == sorted(
        (PublishStatus.PUBLISHED, PublishStatus.CONFLICT)
    )
    assert left.previous_head == 1
    assert right.previous_head in {1, _SECOND_REVISION}
    winner = await registry.head("plugin")
    assert winner is not None
    assert winner.revision_id in {2, 3}


@pytest.mark.asyncio
async def test_trust_exception_revocation_and_current_drain_are_explicit() -> None:
    class BrokenGateway:
        async def check(self, **kwargs):
            raise RuntimeError("secret")

    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    publisher = RevisionPublisher(
        registry=registry,
        router=router,
        trust_gateway=BrokenGateway(),
    )
    failed = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    assert failed.status is PublishStatus.TRUST_DENIED
    await registry.compare_and_swap(
        "plugin",
        None,
        HeadDescriptor(1, envelope(1).artifact_digest),
    )
    await router.install_verified("plugin", envelope(1))
    lease = await router.acquire("plugin")
    wait = asyncio.create_task(lease.revocation_wait())
    assert await router.revoke("plugin") == 1
    await wait
    with pytest.raises(RevisionUnavailable):
        await lease.ensure_current()
    with pytest.raises(RevisionUnavailable):
        await router.acquire("plugin")
    current_drain = await router.drain("plugin", 1, timeout_seconds=0)
    assert current_drain.status is DrainStatus.OUTCOME_UNKNOWN
    await lease.release()
    assert await router.revoke("missing") is None
    with pytest.raises(RevisionUnavailable):
        await router.acquire("missing")


@pytest.mark.asyncio
async def test_registry_rejects_wrong_expected_head_and_downgrade() -> None:
    registry = InMemoryAtomicHeadRegistry()
    one = HeadDescriptor(1, "sha256:one")
    two = HeadDescriptor(2, "sha256:two")
    assert await registry.compare_and_swap("plugin", 9, one) is False
    assert await registry.compare_and_swap("plugin", None, one) is True
    assert await registry.compare_and_swap("plugin", 1, one) is False
    assert await registry.compare_and_swap("plugin", 1, two) is True
    assert await registry.head("plugin") == two


@pytest.mark.asyncio
async def test_router_can_serve_stable_revision_after_stored_evidence_expires() -> None:
    stale_envelope = RevisionEnvelope(
        revision_id=1,
        artifact_digest=envelope(1).artifact_digest,
        payload="stable",
        trust=trust(expires_in=1, checked_ago=2),
    )
    registry = InMemoryAtomicHeadRegistry()
    await registry.compare_and_swap(
        "plugin",
        None,
        HeadDescriptor(1, stale_envelope.artifact_digest),
    )
    router = RevisionRouter[str](registry)
    await router.install_verified("plugin", stale_envelope)
    lease = await router.acquire("plugin")
    assert lease.payload == "stable"
    await lease.ensure_current()
    await lease.release()


@pytest.mark.asyncio
async def test_revoke_neutralizes_local_head_before_desired_head_can_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    one = envelope(1)
    two = envelope(_SECOND_REVISION)
    await registry.compare_and_swap("plugin", None, HeadDescriptor(1, one.artifact_digest))
    await router.install_verified("plugin", one)
    lease = await router.acquire("plugin")
    await router.stage_verified("plugin", two)
    await registry.compare_and_swap("plugin", 1, HeadDescriptor(2, two.artifact_digest))

    second_phase_started = asyncio.Event()
    release_second_phase = asyncio.Event()
    original_revoke_revision = router.revoke_revision

    async def blocking_revoke_revision(plugin_id: str, revision_id: int) -> bool:
        second_phase_started.set()
        await release_second_phase.wait()
        return await original_revoke_revision(plugin_id, revision_id)

    monkeypatch.setattr(router, "revoke_revision", blocking_revoke_revision)
    await router._lock.acquire()
    revoke = asyncio.create_task(router.revoke("plugin"))
    await asyncio.sleep(0)
    activate = asyncio.create_task(router.activate_if_desired("plugin", _SECOND_REVISION))
    await asyncio.sleep(0)
    router._lock.release()
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    try:
        await activate
        assert router._revisions["plugin"][1].revoked is True
    finally:
        release_second_phase.set()
    assert await revoke == 1
    with pytest.raises(RevisionUnavailable) as revoked:
        await lease.ensure_usable()
    assert revoked.value.reason == "revoked"
    active = await router.acquire("plugin")
    assert active.revision_id == _SECOND_REVISION
    await active.release()


@pytest.mark.asyncio
async def test_revoke_fails_closed_when_local_head_record_is_missing() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    one = envelope(1)
    await registry.compare_and_swap("plugin", None, HeadDescriptor(1, one.artifact_digest))
    await router.install_verified("plugin", one)
    router._revisions["plugin"].pop(1)

    assert await router.revoke("plugin") is None


@pytest.mark.asyncio
async def test_revoked_staged_revision_cannot_be_activated() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    one = envelope(1)
    await registry.compare_and_swap("plugin", None, HeadDescriptor(1, one.artifact_digest))
    await router.stage_verified("plugin", one)
    assert await router.revoke_revision("plugin", 1)

    with pytest.raises(RevisionUnavailable) as revoked:
        await router.activate_if_desired("plugin", 1)
    assert revoked.value.reason == "revoked"
    with pytest.raises(RevisionUnavailable):
        await router.acquire("plugin")


@pytest.mark.asyncio
async def test_router_rejects_mismatch_duplicate_downgrade_and_released_lease() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    one = envelope(1)
    two = envelope(2)
    with pytest.raises(RevisionUnavailable):
        await router.install_verified("plugin", one)
    await registry.compare_and_swap(
        "plugin",
        None,
        HeadDescriptor(1, one.artifact_digest),
    )
    await router.install_verified("plugin", one)
    with pytest.raises(RevisionUnavailable):
        await router.install_verified("plugin", one)
    await registry.compare_and_swap(
        "plugin",
        1,
        HeadDescriptor(2, two.artifact_digest),
    )
    with pytest.raises(RevisionUnavailable):
        await router.install_verified("plugin", one)
    await router.install_verified("plugin", two)
    lease = await router.acquire("plugin")
    assert lease.released is False
    await lease.release()
    assert lease.released is True
    with pytest.raises(RevisionUnavailable):
        await lease.ensure_current()
    missing = await router.drain("missing", 99, timeout_seconds=0)
    assert missing.status is DrainStatus.OUTCOME_UNKNOWN


@pytest.mark.asyncio
async def test_cas_winner_that_cannot_install_is_not_loaded_and_not_switched() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RejectingRouter(registry)
    publisher = RevisionPublisher(
        registry=registry,
        router=router,
        trust_gateway=Gateway(trust()),
    )
    result = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    assert result.status is PublishStatus.NOT_LOADED
    head = await registry.head("plugin")
    assert head is None


@pytest.mark.asyncio
async def test_local_router_rejects_digest_mismatch_and_non_monotonic_install() -> None:
    registry = MutableRegistry(HeadDescriptor(5, envelope(5).artifact_digest))
    router = RevisionRouter[str](registry)
    await router.install_verified("plugin", envelope(5))
    registry.descriptor = HeadDescriptor(4, envelope(4).artifact_digest)
    with pytest.raises(RevisionUnavailable):
        await router.install_verified("plugin", envelope(4))
    registry.descriptor = HeadDescriptor(5, "sha256:mismatch")
    with pytest.raises(RevisionUnavailable):
        await router.acquire("plugin")


@pytest.mark.asyncio
async def test_late_activation_cannot_regress_local_head() -> None:
    registry = MutableRegistry(HeadDescriptor(1, envelope(1).artifact_digest))
    router = RevisionRouter[str](registry)
    await router.install_verified("plugin", envelope(1))
    await router.stage_verified("plugin", envelope(_SECOND_REVISION))
    registry.descriptor = HeadDescriptor(_THIRD_REVISION, envelope(_THIRD_REVISION).artifact_digest)
    await router.install_verified("plugin", envelope(_THIRD_REVISION))

    registry.descriptor = HeadDescriptor(
        _SECOND_REVISION,
        envelope(_SECOND_REVISION).artifact_digest,
    )
    with pytest.raises(RevisionUnavailable) as regressed:
        await router.activate_if_desired("plugin", _SECOND_REVISION)
    assert regressed.value.reason == "non_monotonic"

    registry.descriptor = HeadDescriptor(_THIRD_REVISION, envelope(_THIRD_REVISION).artifact_digest)
    active = await router.acquire("plugin")
    assert active.revision_id == _THIRD_REVISION
    await active.release()


@pytest.mark.asyncio
async def test_acquire_rechecks_desired_head_after_router_lock_wait() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    one = envelope(1)
    two = envelope(_SECOND_REVISION)
    await registry.compare_and_swap("plugin", None, HeadDescriptor(1, one.artifact_digest))
    await router.install_verified("plugin", one)
    await router.stage_verified("plugin", two)

    await router._lock.acquire()
    acquire = asyncio.create_task(router.acquire("plugin"))
    await asyncio.sleep(0)
    await registry.compare_and_swap(
        "plugin",
        1,
        HeadDescriptor(_SECOND_REVISION, two.artifact_digest),
    )
    router._lock.release()

    with pytest.raises(RevisionUnavailable):
        await acquire


@pytest.mark.asyncio
async def test_drain_wait_succeeds_after_last_two_leases_release() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    publisher = RevisionPublisher(
        registry=registry,
        router=router,
        trust_gateway=Gateway(trust()),
    )
    await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    first = await router.acquire("plugin")
    second = await router.acquire("plugin")
    await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(2),
        expected_head=1,
    )
    assert await router.revoke_revision("plugin", 1)
    assert not await router.revoke_revision("plugin", 99)
    draining = asyncio.create_task(router.drain("plugin", 1, timeout_seconds=1))
    await asyncio.sleep(0)
    await first.release()
    assert not draining.done()
    await second.release()
    result = await draining
    assert result.status is DrainStatus.COMPLETED


@pytest.mark.asyncio
async def test_publish_cas_race_returns_conflict_without_switching() -> None:
    registry = LosingRegistry()
    router = RevisionRouter[str](registry)
    publisher = RevisionPublisher(
        registry=registry,
        router=router,
        trust_gateway=Gateway(trust()),
    )
    result = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    assert result.status is PublishStatus.CONFLICT


@pytest.mark.asyncio
async def test_activation_failures_and_staged_cleanup_are_explicit() -> None:
    registry = InMemoryAtomicHeadRegistry()
    router = RevisionRouter[str](registry)
    with pytest.raises(RevisionUnavailable):
        await router.activate_if_desired("plugin", 99)

    await registry.compare_and_swap(
        "plugin",
        None,
        HeadDescriptor(1, envelope(1).artifact_digest),
    )
    await router.install_verified("plugin", envelope(1))
    await router.discard_staged("plugin", 1)
    lease = await router.acquire("plugin")
    assert lease.revision_id == 1
    await lease.release()

    failing_registry = InMemoryAtomicHeadRegistry()
    failing_router = ActivationFailureRouter(failing_registry)
    publisher = RevisionPublisher(
        registry=failing_registry,
        router=failing_router,
        trust_gateway=Gateway(trust()),
    )
    result = await publisher.publish(
        plugin_id="plugin",
        tenant_id="tenant",
        caller_id="caller",
        envelope=envelope(1),
        expected_head=None,
    )
    assert result.status is PublishStatus.NOT_LOADED
