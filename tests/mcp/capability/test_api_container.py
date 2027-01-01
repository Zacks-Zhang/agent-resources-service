"""container 组装与应用服务适配器的行为。"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Literal, cast

import pytest
from joserfc import jwk
from mcp.capability.capability_support import (
    DIGEST_B,
    DIGEST_C,
    NOW,
    SnapshotSpec,
    alias_entries,
    make_entry,
    make_key,
    make_mapping,
    make_snapshot,
)

from ars.domains.mcp.api.container import (
    ControlPlaneDependencies,
    KeyLifecycle,
    RefreshPublisher,
    ViewConfigWriter,
    ViewOpener,
)
from ars.domains.mcp.api.errors import ControlPlaneUnavailable
from ars.domains.mcp.api.services import (
    ApplicationControlPlaneServices,
    build_services,
)
from ars.domains.mcp.application.config import ViewConfig, ViewConfigPort
from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.ports import (
    BindingConfigRepository,
    CapabilityViewRepository,
    ExpectedBase,
    PublishOutcome,
    RefreshTask,
    RefreshTaskRepository,
    SigningKeyRepository,
    StoredSnapshot,
)
from ars.domains.mcp.application.publish import RefreshRequest
from ars.domains.mcp.application.view_service import OpenedCapabilityView
from ars.domains.mcp.domain.catalog import (
    CapabilitySnapshot,
    DiscoveredCapability,
    SourceBinding,
    SourceType,
)
from ars.domains.mcp.domain.errors import ExpectedBaseMismatch, SigningKeyUnusable
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import ControlFacts, control_facts_digest
from ars.domains.mcp.domain.keys import KeyEvent, KeyState, SigningKey
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts, overlay_digest
from ars.domains.mcp.domain.ports import Clock, DiscoveryPort, SnapshotSigner
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import (
    JwsSnapshotSigner,
    envelope_payload,
    sign_envelope,
)
from ars.domains.mcp.domain.view import ViewHandle

SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-a", workspace_id="ws-1")
EXPECTED = ExpectedBase(head_epoch=1, snapshot_revision=2, overlay_revision=4)
SNAPSHOT_REVISION = 2
OVERLAY_REVISION = 4
HEARTBEAT_LEASE_SECONDS = 10
MIN_HEARTBEATS = 2


@dataclass
class FakeViews:
    head: ViewHead | None = None
    stored: StoredSnapshot | None = None
    overlay: RouteAvailabilityOverlay | None = None

    async def load_head(self, scope: CallerScope) -> ViewHead | None:
        del scope
        return self.head

    async def load_snapshot(
        self, scope: CallerScope, snapshot_revision: int
    ) -> StoredSnapshot | None:
        del scope, snapshot_revision
        return self.stored

    async def load_overlay(
        self, scope: CallerScope, snapshot_revision: int, overlay_revision: int
    ) -> RouteAvailabilityOverlay | None:
        del scope, snapshot_revision, overlay_revision
        return self.overlay

    async def publish_snapshot(self, scope: CallerScope, *, publication) -> PublishOutcome:
        del scope, publication
        raise AssertionError("not used")

    async def publish_overlay(self, scope: CallerScope, *, publication) -> PublishOutcome:
        del scope, publication
        raise AssertionError("not used")


@dataclass
class FakeKeys:
    key: SigningKey | None = None
    events: tuple[KeyEvent, ...] = ()

    async def current_key(self, key_id: str) -> SigningKey | None:
        del key_id
        return self.key

    async def active_key(self, *, now: datetime) -> SigningKey | None:
        del now
        return self.key

    async def append_key(
        self, key: SigningKey, event: KeyEvent, *, previous: SigningKey | None
    ) -> None:
        del key, event, previous

    async def replay(self, key_id: str, *, after_revision: int, limit: int) -> tuple[KeyEvent, ...]:
        del key_id, limit
        return tuple(event for event in self.events if event.key_revision > after_revision)


@dataclass
class FakeTasks:
    tasks: dict[str, RefreshTask] = field(default_factory=dict)
    by_key: dict[str, str] = field(default_factory=dict)
    leases: dict[str, tuple[str, int]] = field(default_factory=dict)
    finished: list[tuple[str, str, str | None, str, int]] = field(default_factory=list)
    renew_result: bool = True
    renewed: int = 0
    renew_signal: asyncio.Event = field(default_factory=asyncio.Event)
    finished_owner: str | None = None
    finished_epoch: int | None = None
    lose_create: bool = False
    hide_first_lookup: bool = False
    looked_up: bool = False

    async def create(
        self,
        scope: CallerScope,
        *,
        task_id: str,
        idempotency_key: str,
        lease_owner: str = "worker-1",
        lease_seconds: int = 30,
    ) -> bool:
        del scope, lease_seconds
        if self.lose_create:
            return False
        self.tasks[task_id] = RefreshTask(task_id, "queued", None, None)
        self.by_key[idempotency_key] = task_id
        self.leases[task_id] = (lease_owner, 1)
        return True

    async def finish(  # noqa: PLR0913 - mirrors RefreshTaskRepository fencing contract
        self,
        scope: CallerScope,
        *,
        task_id: str,
        status: Literal["succeeded", "failed"],
        snapshot_revision: int | None,
        error_code: str | None = None,
        lease_owner: str,
        lease_epoch: int,
    ) -> bool:
        del scope
        current = self.tasks.get(task_id)
        if current is None or current.status not in ("queued", "running"):
            return False
        if self.leases.get(task_id) != (lease_owner, lease_epoch):
            return False
        self.tasks[task_id] = RefreshTask(task_id, status, snapshot_revision, error_code)
        self.finished.append((task_id, status, error_code, lease_owner, lease_epoch))
        self.finished_owner = lease_owner
        self.finished_epoch = lease_epoch
        return True

    async def renew(
        self,
        scope: CallerScope,
        *,
        task_id: str,
        lease_owner: str,
        lease_epoch: int,
        lease_seconds: int,
    ) -> bool:
        del scope, lease_seconds
        self.renewed += 1
        self.renew_signal.set()
        if not self.renew_result:
            return False
        return self.leases.get(task_id) == (lease_owner, lease_epoch) and task_id in self.tasks

    async def load(self, scope: CallerScope, task_id: str) -> RefreshTask | None:
        del scope
        return self.tasks.get(task_id)

    async def load_by_key(self, scope: CallerScope, idempotency_key: str) -> RefreshTask | None:
        del scope
        if self.hide_first_lookup and not self.looked_up:
            self.looked_up = True
            return None
        task_id = self.by_key.get(idempotency_key)
        return self.tasks.get(task_id) if task_id else None


@dataclass
class FakeBindings:
    bindings: tuple[SourceBinding, ...] = ()

    async def replace_bindings(self, scope: CallerScope, bindings) -> None:
        del scope
        self.bindings = tuple(bindings)

    async def current_bindings(self, scope: CallerScope) -> tuple[SourceBinding, ...]:
        del scope
        return self.bindings


@dataclass
class FakeConfig:
    writable: bool = True

    async def current_config(self, scope: CallerScope) -> ViewConfig:
        del scope
        return ViewConfig(exposure_config_revision=1, alias_config_revision=1)

    async def replace_config(self, scope: CallerScope, config: ViewConfig) -> None:
        del scope, config


@dataclass
class FakeDiscovery:
    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]:
        del scope, bindings
        return ()


@dataclass
class FakeFacts:
    async def current_facts(
        self, scope: CallerScope, snapshot_revision: int, mapping_ids: Sequence[str]
    ) -> Mapping[str, MappingControlFacts]:
        del scope, snapshot_revision, mapping_ids
        return {}


@dataclass
class FakePrivateKeys:
    async def private_jwk(self, key_id: str, key_revision: int) -> Mapping[str, object] | None:
        del key_id, key_revision
        return None


@dataclass
class FakePublisher:
    outcome: PublishOutcome | None = None
    error: Exception | None = None
    requests: list[RefreshRequest] = field(default_factory=list)

    async def refresh(self, scope: CallerScope, *, request: RefreshRequest) -> PublishOutcome:
        del scope
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        assert self.outcome is not None
        return self.outcome

    async def publish_overlay(self, scope: CallerScope, *, expected, actor) -> PublishOutcome:
        del scope, expected, actor
        raise AssertionError("not used")


@dataclass
class FakeKeyService:
    key: SigningKey | None = None

    async def register(self, registration) -> SigningKey:
        del registration
        raise AssertionError("not used")

    async def retire(self, key_id: str, *, reason: str, evidence_ref: str) -> SigningKey:
        del key_id, reason, evidence_ref
        raise AssertionError("not used")

    async def revoke(
        self, key_id: str, *, reason: str, evidence_ref: str, revocation_id: str
    ) -> SigningKey:
        del key_id, reason, evidence_ref, revocation_id
        assert self.key is not None
        return self.key


@dataclass
class FakeViewService:
    opened: OpenedCapabilityView | None = None

    async def open_capability_view(self, scope: CallerScope) -> OpenedCapabilityView:
        del scope
        assert self.opened is not None
        return self.opened

    def resolve_mapping(self, view, *, capability_kind, public_name):
        del view, capability_kind, public_name
        raise AssertionError("not used")

    def resolve_mapping_by_id(self, view, *, mapping_id):
        del view, mapping_id
        raise AssertionError("not used")


def _head(*, epoch: int = 1) -> ViewHead:
    entry = make_entry(make_mapping())
    snapshot = make_snapshot([make_mapping()], SnapshotSpec(revision=2))
    return ViewHead(
        workspace_id="ws-1",
        head_epoch=epoch,
        snapshot_revision=2,
        snapshot_digest=snapshot.snapshot_digest,
        overlay_revision=4,
        overlay_digest=overlay_digest("ws-1", 2, (entry,)),
        basis_digest=DIGEST_B,
        updated_at=NOW,
        updated_by="tester",
    )


def _overlay() -> RouteAvailabilityOverlay:
    mapping = make_mapping()
    entry = make_entry(mapping)
    return RouteAvailabilityOverlay(
        workspace_id="ws-1",
        snapshot_revision=2,
        overlay_revision=4,
        overlay_digest=overlay_digest("ws-1", 2, (entry,)),
        basis_digest=DIGEST_B,
        mapping_count=1,
        entries=(entry,),
        created_at=NOW,
    )


def _stored() -> StoredSnapshot:
    mapping = make_mapping()
    return StoredSnapshot(
        snapshot=make_snapshot([mapping], SnapshotSpec(revision=2)),
        mappings=(mapping,),
        alias_entries=tuple(alias_entries((mapping,))),
        migrations=(),
    )


def _handle(*, epoch: int = 1, digest: str = DIGEST_B) -> ViewHandle:
    return ViewHandle(
        head_epoch=epoch,
        snapshot_revision=2,
        snapshot_digest=digest,
        overlay_revision=4,
        overlay_digest=DIGEST_C,
        basis_digest=DIGEST_B,
        signing_key_id="key-1",
        signing_key_revision=1,
        key_state=KeyState.ACTIVE,
        control_facts_digest=control_facts_digest(
            ControlFacts(
                signing_key_id="key-1",
                key_revision=1,
                state=KeyState.ACTIVE,
                binding_control_revisions={"binding-1": 1},
                trust_view_revision=1,
                health_revision=1,
            )
        ),
        signature_valid=True,
        usable=True,
    )


def _opened() -> OpenedCapabilityView:
    stored = _stored()
    return OpenedCapabilityView(
        handle=_handle(digest=stored.snapshot.snapshot_digest),
        snapshot=stored.snapshot,
        overlay=_overlay(),
    )


def _services(**overrides: object) -> ApplicationControlPlaneServices:
    values: dict[str, object] = {
        "publisher": FakePublisher(),
        "key_service": FakeKeyService(),
        "view_service": FakeViewService(opened=_opened()),
        "keys": FakeKeys(),
        "tasks": FakeTasks(),
        "bindings": FakeBindings(),
        "config": FakeConfig(),
        "discovery": FakeDiscovery(),
        "views": FakeViews(head=_head(), stored=_stored(), overlay=_overlay()),
        "signer": JwsSnapshotSigner(),
        "clock": _Clock(),
        "lease_seconds": 60,
        "heartbeat_interval": 20.0,
    }
    values.update(overrides)
    return ApplicationControlPlaneServices(
        publisher=cast("RefreshPublisher", values["publisher"]),
        key_service=cast("KeyLifecycle", values["key_service"]),
        view_service=cast("ViewOpener", values["view_service"]),
        keys=cast("SigningKeyRepository", values["keys"]),
        tasks=cast("RefreshTaskRepository", values["tasks"]),
        bindings=cast("BindingConfigRepository", values["bindings"]),
        config=cast("ViewConfigPort", values["config"]),
        discovery=cast("DiscoveryPort", values["discovery"]),
        views=cast("CapabilityViewRepository", values["views"]),
        signer=cast("SnapshotSigner", values["signer"]),
        clock=cast("Clock", values["clock"]),
        lease_seconds=cast("int", values["lease_seconds"]),
        heartbeat_interval=cast("float", values["heartbeat_interval"]),
    )


@dataclass(frozen=True)
class _Clock:
    def now(self) -> datetime:
        return NOW


@pytest.mark.asyncio
async def test_head_uses_view_service_revisions() -> None:
    diagnostics = await _services().head(SCOPE)
    assert diagnostics.handle.head_epoch == 1
    assert diagnostics.binding_control_revisions == {str(make_mapping().mapping_id): 1}
    assert diagnostics.trust_view_revision == 1
    assert diagnostics.health_revision == 1


@pytest.mark.asyncio
async def test_view_uses_view_service_for_head_revision() -> None:
    diagnostics = await _services().view(SCOPE, snapshot_revision=2, overlay_revision=4)
    assert diagnostics.handle.head_epoch == 1
    assert diagnostics.snapshot.snapshot_revision == SNAPSHOT_REVISION


@pytest.mark.asyncio
async def test_view_loads_pinned_revision_and_verifies_signature() -> None:
    private, public = _key_pair()
    key = make_key()
    key = SigningKey(
        key_id=key.key_id,
        key_revision=key.key_revision,
        public_key_jwk=public,
        state=KeyState.ACTIVE,
        not_before=key.not_before,
        not_after=key.not_after,
    )
    stored = _stored()
    snapshot = _signed_snapshot(stored.snapshot, private, key)
    services = _services(
        keys=FakeKeys(key=key),
        views=FakeViews(head=None, stored=_stored_with(snapshot), overlay=_overlay()),
    )
    diagnostics = await services.view(SCOPE, snapshot_revision=2, overlay_revision=4)
    assert diagnostics.handle.signature_valid is True
    assert diagnostics.handle.head_epoch == 1


@pytest.mark.asyncio
async def test_view_pinned_missing_view_is_unavailable() -> None:
    services = _services(views=FakeViews(head=None, stored=None, overlay=None))
    with pytest.raises(CapabilityViewUnavailable):
        await services.view(SCOPE, snapshot_revision=2, overlay_revision=4)


@pytest.mark.asyncio
async def test_view_pinned_requires_current_key() -> None:
    services = _services(keys=FakeKeys(key=None))
    with pytest.raises(SigningKeyUnusable):
        await services.view(SCOPE, snapshot_revision=1, overlay_revision=1)


@pytest.mark.asyncio
async def test_start_refresh_returns_existing_task_for_idempotency_key() -> None:
    tasks = FakeTasks()
    await tasks.create(SCOPE, task_id="task-1", idempotency_key="key-1")
    task = await _services(tasks=tasks).start_refresh(
        SCOPE, expected=EXPECTED, idempotency_key="key-1"
    )
    assert task.task_id == "task-1"
    assert task.status == "queued"


@pytest.mark.asyncio
async def test_start_refresh_returns_winner_when_create_loses_race() -> None:
    tasks = FakeTasks()
    await tasks.create(SCOPE, task_id="task-1", idempotency_key="key-1")
    tasks.lose_create = True
    tasks.hide_first_lookup = True

    task = await _services(tasks=tasks).start_refresh(
        SCOPE, expected=EXPECTED, idempotency_key="key-1"
    )

    assert task.task_id == "task-1"


@pytest.mark.asyncio
async def test_start_refresh_creates_a_new_task_when_race_has_no_existing_task() -> None:
    tasks = FakeTasks(lose_create=True)

    task = await _services(tasks=tasks).start_refresh(
        SCOPE, expected=EXPECTED, idempotency_key="missing-key"
    )

    assert task.status == "queued"


@pytest.mark.asyncio
async def test_start_refresh_runs_and_succeeds() -> None:
    publisher = FakePublisher(outcome=PublishOutcome(head=_head(epoch=2), status="published"))
    services = _services(publisher=publisher)
    task = await services.start_refresh(SCOPE, expected=EXPECTED, idempotency_key=None)
    assert task.status == "queued"
    await asyncio.gather(*services._background)
    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None
    assert stored.status == "succeeded"
    assert stored.snapshot_revision == SNAPSHOT_REVISION


@pytest.mark.asyncio
async def test_start_refresh_allows_overlay_and_epoch_advance_for_same_snapshot() -> None:
    publisher = FakePublisher(outcome=PublishOutcome(head=_head(epoch=2), status="published"))
    views = FakeViews(head=replace(_head(), overlay_revision=5))
    services = _services(views=views, publisher=publisher)
    expected = ExpectedBase(head_epoch=9, snapshot_revision=2, overlay_revision=4)

    task = await services.start_refresh(SCOPE, expected=expected, idempotency_key=None)

    assert task.status == "queued"
    await asyncio.gather(*services._background)
    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None
    assert stored.status == "succeeded"
    assert stored.snapshot_revision == SNAPSHOT_REVISION
    assert publisher.requests[0].expected == expected


@pytest.mark.asyncio
async def test_start_refresh_rejects_snapshot_advance_without_creating_task() -> None:
    tasks = FakeTasks()
    publisher = FakePublisher()
    views = FakeViews(head=replace(_head(), snapshot_revision=3, overlay_revision=5))
    services = _services(views=views, tasks=tasks, publisher=publisher)

    with pytest.raises(ExpectedBaseMismatch):
        await services.start_refresh(SCOPE, expected=EXPECTED, idempotency_key=None)

    assert tasks.tasks == {}
    assert publisher.requests == []


@pytest.mark.asyncio
async def test_start_refresh_without_head_accepts_zero_snapshot_base() -> None:
    publisher = FakePublisher(outcome=PublishOutcome(head=_head(epoch=2), status="published"))
    services = _services(views=FakeViews(head=None, stored=None, overlay=None), publisher=publisher)
    expected = ExpectedBase(head_epoch=0, snapshot_revision=0, overlay_revision=0)

    task = await services.start_refresh(SCOPE, expected=expected, idempotency_key=None)

    assert task.status == "queued"
    await asyncio.gather(*services._background)
    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None
    assert stored.status == "succeeded"
    assert stored.snapshot_revision == SNAPSHOT_REVISION
    assert publisher.requests[0].expected == expected


@pytest.mark.asyncio
async def test_start_refresh_without_head_rejects_nonzero_snapshot_base() -> None:
    tasks = FakeTasks()
    publisher = FakePublisher()
    services = _services(
        views=FakeViews(head=None, stored=None, overlay=None),
        tasks=tasks,
        publisher=publisher,
    )
    expected = ExpectedBase(head_epoch=0, snapshot_revision=1, overlay_revision=0)

    with pytest.raises(ExpectedBaseMismatch):
        await services.start_refresh(SCOPE, expected=expected, idempotency_key=None)

    assert tasks.tasks == {}
    assert publisher.requests == []


@pytest.mark.asyncio
async def test_view_falls_back_when_head_advances_during_open() -> None:
    opened = _opened()
    advanced_snapshot = replace(opened.snapshot, snapshot_revision=SNAPSHOT_REVISION + 1)
    advanced_overlay = replace(
        opened.overlay,
        snapshot_revision=SNAPSHOT_REVISION + 1,
        overlay_revision=OVERLAY_REVISION + 1,
    )
    advanced = replace(
        opened,
        handle=replace(
            opened.handle,
            snapshot_revision=SNAPSHOT_REVISION + 1,
            overlay_revision=OVERLAY_REVISION + 1,
            snapshot_digest=advanced_snapshot.snapshot_digest,
            overlay_digest=advanced_overlay.overlay_digest,
        ),
        snapshot=advanced_snapshot,
        overlay=advanced_overlay,
    )
    services = _services(
        view_service=FakeViewService(opened=advanced),
        keys=FakeKeys(key=make_key()),
    )

    diagnostics = await services.view(
        SCOPE, snapshot_revision=SNAPSHOT_REVISION, overlay_revision=OVERLAY_REVISION
    )

    assert diagnostics.handle.snapshot_revision == SNAPSHOT_REVISION


@pytest.mark.asyncio
async def test_start_refresh_records_domain_failure() -> None:
    publisher = FakePublisher(error=ExpectedBaseMismatch())
    tasks = FakeTasks()
    services = _services(publisher=publisher, tasks=tasks)
    task = await services.start_refresh(SCOPE, expected=EXPECTED, idempotency_key=None)
    await asyncio.gather(*services._background)
    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None
    assert stored.status == "failed"
    assert stored.error_code == "expected_base_mismatch"
    assert tasks.finished_owner == services.worker_id
    assert tasks.finished_epoch == 1
    assert tasks.finished == [
        (task.task_id, "failed", "expected_base_mismatch", services.worker_id, 1)
    ]


@pytest.mark.asyncio
async def test_start_refresh_records_unexpected_failure() -> None:
    publisher = FakePublisher(error=RuntimeError("boom"))
    tasks = FakeTasks()
    services = _services(publisher=publisher, tasks=tasks)
    task = await services.start_refresh(SCOPE, expected=EXPECTED, idempotency_key=None)
    await asyncio.gather(*services._background)
    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None
    assert stored.error_code == "refresh_failed"
    assert tasks.finished_owner == services.worker_id
    assert tasks.finished_epoch == 1
    assert tasks.finished == [(task.task_id, "failed", "refresh_failed", services.worker_id, 1)]


@pytest.mark.asyncio
async def test_refresh_task_returns_none_when_unknown() -> None:
    assert await _services().refresh_task(SCOPE, "missing") is None


@pytest.mark.asyncio
async def test_revoke_key_returns_event() -> None:
    key = make_key()
    event = KeyEvent(
        event_id="event-2",
        key_id=key.key_id,
        key_revision=2,
        state=KeyState.REVOKED,
        effective_at=NOW,
        revocation_id="rev-1",
        reason="revoked",
        evidence_ref="evidence-1",
    )
    services = _services(
        key_service=FakeKeyService(key=key),
        keys=FakeKeys(key=key, events=(event,)),
    )
    revoked = await services.revoke_key(
        key_id=key.key_id,
        reason="revoked",
        evidence_ref="evidence-1",
        revocation_id=None,
    )
    assert revoked.event.event_id == "event-2"


@pytest.mark.asyncio
async def test_revoke_key_requires_visible_event() -> None:
    key = make_key()
    services = _services(key_service=FakeKeyService(key=key), keys=FakeKeys(key=key))
    with pytest.raises(SigningKeyUnusable):
        await services.revoke_key(
            key_id=key.key_id,
            reason="revoked",
            evidence_ref="evidence-1",
            revocation_id="rev-1",
        )


@pytest.mark.asyncio
async def test_replay_events_delegates_to_keys() -> None:
    event = KeyEvent(
        event_id="event-1",
        key_id="key-1",
        key_revision=1,
        state=KeyState.ACTIVE,
        effective_at=NOW,
        revocation_id=None,
        reason="registered",
        evidence_ref="evidence-1",
    )
    services = _services(keys=FakeKeys(events=(event,)))
    events = await services.replay_events(key_id="key-1", after_revision=0, limit=10)
    assert events == (event,)


@pytest.mark.asyncio
async def test_replace_bindings_writes_config() -> None:
    bindings = FakeBindings()
    services = _services(bindings=bindings)
    count = await services.replace_bindings(
        SCOPE,
        bindings=(
            SourceBinding(
                binding_id="b1",
                binding_revision="1",
                source_type=SourceType.UPSTREAM_SERVER,
            ),
        ),
        exposure_config_revision=2,
        alias_config_revision=3,
    )
    assert count == 1
    assert bindings.bindings[0].binding_id == "b1"


@pytest.mark.asyncio
async def test_replace_bindings_requires_config_writer() -> None:
    services = _services(config=_ReadOnlyConfig())
    with pytest.raises(ControlPlaneUnavailable):
        await services.replace_bindings(
            SCOPE, bindings=(), exposure_config_revision=1, alias_config_revision=1
        )


@dataclass
class _ReadOnlyConfig:
    async def current_config(self, scope: CallerScope) -> ViewConfig:
        del scope
        return ViewConfig(exposure_config_revision=1, alias_config_revision=1)


def test_build_services_assembles_application_services() -> None:
    deps = ControlPlaneDependencies(
        views=FakeViews(),
        keys=FakeKeys(),
        tasks=FakeTasks(),
        bindings=FakeBindings(),
        config=FakeConfig(),
        discovery=FakeDiscovery(),
        facts=FakeFacts(),
        signer=JwsSnapshotSigner(),
        private_keys=FakePrivateKeys(),
        clock=_Clock(),
    )
    services = build_services(deps)
    assert isinstance(services, ApplicationControlPlaneServices)
    assert isinstance(deps.config, ViewConfigWriter)


def _key_pair() -> tuple[dict[str, str], dict[str, str]]:
    key = jwk.generate_key("OKP", "Ed25519")
    return (
        cast("dict[str, str]", dict(key.as_dict(private=True))),
        cast("dict[str, str]", dict(key.as_dict(private=False))),
    )


def _signed_snapshot(
    snapshot: CapabilitySnapshot, private: Mapping[str, object], key: SigningKey
) -> CapabilitySnapshot:
    signature = sign_envelope(
        envelope_payload(snapshot),
        key_id=key.key_id,
        key_revision=key.key_revision,
        private_jwk=private,
    )
    return replace(snapshot, view_signature=signature)


def _stored_with(snapshot: CapabilitySnapshot) -> StoredSnapshot:
    return StoredSnapshot(
        snapshot=snapshot,
        mappings=snapshot.mappings,
        alias_entries=tuple(alias_entries(snapshot.mappings)),
        migrations=(),
    )


@pytest.mark.asyncio
async def test_view_pinned_reports_invalid_signature() -> None:
    _private, public = _key_pair()
    key = make_key()
    key = SigningKey(
        key_id=key.key_id,
        key_revision=key.key_revision,
        public_key_jwk=public,
        state=KeyState.ACTIVE,
        not_before=key.not_before,
        not_after=key.not_after,
    )
    services = _services(
        keys=FakeKeys(key=key),
        views=FakeViews(head=None, stored=_stored(), overlay=_overlay()),
    )
    diagnostics = await services.view(SCOPE, snapshot_revision=2, overlay_revision=4)
    assert diagnostics.handle.signature_valid is False
    assert diagnostics.handle.usable is False


@pytest.mark.asyncio
async def test_start_refresh_creates_task_when_idempotency_key_is_unknown() -> None:
    task = await _services().start_refresh(SCOPE, expected=EXPECTED, idempotency_key="unknown-key")
    assert task.status == "queued"


@dataclass
class _BlockingPublisher:
    outcome: PublishOutcome
    entered: asyncio.Event = field(default_factory=asyncio.Event)
    release: asyncio.Event = field(default_factory=asyncio.Event)

    async def refresh(self, scope: CallerScope, *, request: RefreshRequest) -> PublishOutcome:
        del scope, request
        self.entered.set()
        await self.release.wait()
        return self.outcome


@pytest.mark.asyncio
async def test_start_refresh_heartbeats_and_completes() -> None:
    publisher = _BlockingPublisher(outcome=PublishOutcome(head=_head(epoch=2), status="published"))
    tasks = FakeTasks()
    services = _services(
        publisher=publisher,
        tasks=tasks,
        lease_seconds=HEARTBEAT_LEASE_SECONDS,
        heartbeat_interval=0.01,
    )

    task = await services.start_refresh(SCOPE, expected=EXPECTED, idempotency_key=None)
    assert task.status == "queued"
    await asyncio.wait_for(publisher.entered.wait(), timeout=5)
    await asyncio.wait_for(tasks.renew_signal.wait(), timeout=5)
    async with asyncio.timeout(5):
        while tasks.renewed < MIN_HEARTBEATS:
            await asyncio.sleep(0.01)
    assert tasks.renewed >= MIN_HEARTBEATS
    publisher.release.set()
    await asyncio.gather(*services._background)

    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None
    assert stored.status == "succeeded"
    assert stored.snapshot_revision == SNAPSHOT_REVISION
    assert tasks.leases[task.task_id] == (services.worker_id, 1)
    assert tasks.finished_owner == services.worker_id
    assert tasks.finished_epoch == 1
    assert tasks.finished == [(task.task_id, "succeeded", None, services.worker_id, 1)]


@pytest.mark.asyncio
async def test_start_refresh_stops_heartbeat_when_lease_is_lost() -> None:
    publisher = _BlockingPublisher(outcome=PublishOutcome(head=_head(epoch=2), status="published"))
    tasks = FakeTasks(renew_result=False)
    services = _services(
        publisher=publisher,
        tasks=tasks,
        lease_seconds=HEARTBEAT_LEASE_SECONDS,
        heartbeat_interval=0.01,
    )

    task = await services.start_refresh(SCOPE, expected=EXPECTED, idempotency_key=None)
    await asyncio.wait_for(publisher.entered.wait(), timeout=5)
    await asyncio.wait_for(tasks.renew_signal.wait(), timeout=5)
    publisher.release.set()
    await asyncio.gather(*services._background)

    await asyncio.sleep(0.05)
    stored = await services.refresh_task(SCOPE, task.task_id)
    assert stored is not None and stored.status == "succeeded"
    assert tasks.renewed == 1
    assert tasks.finished == [(task.task_id, "succeeded", None, services.worker_id, 1)]
    assert services._background == set()
