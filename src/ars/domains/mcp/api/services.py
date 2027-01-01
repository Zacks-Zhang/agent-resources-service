"""API 与应用服务之间的容器协议；由应用层适配器实现。"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from uuid import uuid4

from ars.domains.mcp.api.container import (
    ControlPlaneDependencies,
    HeadDiagnostics,
    KeyLifecycle,
    McpControlPlaneServices,
    RefreshPublisher,
    RevokedKey,
    ViewConfigWriter,
    ViewDiagnostics,
    ViewOpener,
)
from ars.domains.mcp.api.errors import ControlPlaneUnavailable
from ars.domains.mcp.application.candidate import (
    OriginalLocatorAliasPolicy,
    SigningContext,
    SnapshotCandidateBuilder,
)
from ars.domains.mcp.application.config import ViewConfig, ViewConfigPort
from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.keys import SigningKeyService
from ars.domains.mcp.application.ports import (
    BindingConfigRepository,
    CapabilityViewRepository,
    ExpectedBase,
    RefreshTask,
    RefreshTaskRepository,
    SigningKeyRepository,
)
from ars.domains.mcp.application.publish import (
    CapabilityViewPublisher,
    PublisherSources,
    RefreshRequest,
)
from ars.domains.mcp.application.view_service import (
    CapabilityViewService,
    verify_view_integrity,
)
from ars.domains.mcp.domain.catalog import SourceBinding
from ars.domains.mcp.domain.errors import (
    ExpectedBaseMismatch,
    McpControlPlaneError,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import ControlFacts, control_facts_digest
from ars.domains.mcp.domain.keys import KeyEvent, KeyState
from ars.domains.mcp.domain.ports import Clock, DiscoveryPort, SnapshotSigner
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.view import ViewHandle


def build_services(deps: ControlPlaneDependencies) -> McpControlPlaneServices:
    """用真实端口组装应用服务；router 只依赖返回的协议。"""

    signing = SigningContext(
        keys=deps.keys,
        private_keys=deps.private_keys,
        signer=deps.signer,
        clock=deps.clock,
    )
    builder = SnapshotCandidateBuilder(signing=signing, aliases=OriginalLocatorAliasPolicy())
    publisher = CapabilityViewPublisher(
        views=deps.views,
        sources=PublisherSources(bindings=deps.bindings, config=deps.config),
        facts=deps.facts,
        builder=builder,
    )
    return ApplicationControlPlaneServices(
        publisher=publisher,
        key_service=SigningKeyService(keys=deps.keys, clock=deps.clock),
        view_service=CapabilityViewService(
            views=deps.views, keys=deps.keys, signer=deps.signer, clock=deps.clock
        ),
        keys=deps.keys,
        tasks=deps.tasks,
        bindings=deps.bindings,
        config=deps.config,
        discovery=deps.discovery,
        views=deps.views,
        signer=deps.signer,
        clock=deps.clock,
    )


@dataclass(slots=True)
class ApplicationControlPlaneServices:
    """McpControlPlaneServices 的应用层适配器。"""

    publisher: RefreshPublisher
    key_service: KeyLifecycle
    view_service: ViewOpener
    keys: SigningKeyRepository
    tasks: RefreshTaskRepository
    bindings: BindingConfigRepository
    config: ViewConfigPort
    discovery: DiscoveryPort
    views: CapabilityViewRepository
    signer: SnapshotSigner
    clock: Clock
    worker_id: str = field(default_factory=lambda: uuid4().hex)
    lease_seconds: int = 60
    heartbeat_interval: float = 20.0
    _background: set[asyncio.Task[None]] = field(default_factory=set)

    async def head(self, scope: CallerScope) -> HeadDiagnostics:
        opened = await self.view_service.open_capability_view(scope)
        revisions = {
            str(entry.mapping_id): entry.binding_control_revision
            for entry in opened.overlay.entries
        }
        return HeadDiagnostics(
            handle=opened.handle,
            binding_control_revisions=revisions,
            trust_view_revision=max(
                (entry.trust_view_revision for entry in opened.overlay.entries), default=0
            ),
            health_revision=max(
                (entry.health_revision for entry in opened.overlay.entries), default=0
            ),
        )

    async def view(
        self, scope: CallerScope, *, snapshot_revision: int, overlay_revision: int
    ) -> ViewDiagnostics:
        head = await self.views.load_head(scope)
        if (
            head is not None
            and head.snapshot_revision == snapshot_revision
            and head.overlay_revision == overlay_revision
        ):
            opened = await self.view_service.open_capability_view(scope)
            if (
                opened.handle.snapshot_revision == snapshot_revision
                and opened.handle.overlay_revision == overlay_revision
            ):
                return ViewDiagnostics(opened.handle, opened.snapshot, opened.overlay)
        return await self._pinned(scope, snapshot_revision, overlay_revision)

    async def _pinned(
        self, scope: CallerScope, snapshot_revision: int, overlay_revision: int
    ) -> ViewDiagnostics:
        head = await self.views.load_head(scope)
        stored = await self.views.load_snapshot(scope, snapshot_revision)
        overlay = await self.views.load_overlay(scope, snapshot_revision, overlay_revision)
        if stored is None or overlay is None:
            raise CapabilityViewUnavailable("requested capability view is not visible")
        snapshot = verify_view_integrity(head, stored, overlay)
        key = await self.keys.current_key(stored.snapshot.signing_key_id)
        if key is None:
            raise SigningKeyUnusable("current signing key state is unavailable")
        try:
            self.signer.verify(
                snapshot.view_signature,
                snapshot=snapshot,
                key=key,
                now=self.clock.now(),
            )
            signature_valid = True
        except SigningKeyUnusable:
            signature_valid = False
        facts = ControlFacts(
            signing_key_id=key.key_id,
            key_revision=key.key_revision,
            state=key.state,
            binding_control_revisions={
                str(entry.mapping_id): entry.binding_control_revision for entry in overlay.entries
            },
            trust_view_revision=max(
                (entry.trust_view_revision for entry in overlay.entries), default=0
            ),
            health_revision=max((entry.health_revision for entry in overlay.entries), default=0),
        )
        handle = ViewHandle(
            head_epoch=_head_epoch(head),
            snapshot_revision=snapshot_revision,
            snapshot_digest=snapshot.snapshot_digest,
            overlay_revision=overlay_revision,
            overlay_digest=overlay.overlay_digest,
            basis_digest=overlay.basis_digest,
            signing_key_id=snapshot.signing_key_id,
            signing_key_revision=snapshot.signing_key_revision,
            key_state=key.state,
            control_facts_digest=control_facts_digest(facts),
            signature_valid=signature_valid,
            usable=signature_valid and key.state in (KeyState.ACTIVE, KeyState.RETIRING),
        )
        return ViewDiagnostics(handle, snapshot, overlay)

    async def start_refresh(
        self, scope: CallerScope, *, expected: ExpectedBase, idempotency_key: str | None
    ) -> RefreshTask:
        if idempotency_key:
            existing = await self.tasks.load_by_key(scope, idempotency_key)
            if existing is not None:
                return existing
        head = await self.views.load_head(scope)
        observed_snapshot_revision = head.snapshot_revision if head is not None else 0
        if observed_snapshot_revision != expected.snapshot_revision:
            raise ExpectedBaseMismatch("head advanced since the requested expected base")
        task_id = str(uuid4())
        created = await self.tasks.create(
            scope,
            task_id=task_id,
            idempotency_key=idempotency_key or task_id,
            lease_owner=self.worker_id,
            lease_seconds=self.lease_seconds,
        )
        if not created:
            existing = await self.tasks.load_by_key(scope, idempotency_key or task_id)
            if existing is not None:
                return existing
        task = asyncio.create_task(self._run_refresh(scope, expected, task_id, self.worker_id, 1))
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return RefreshTask(
            task_id=task_id, status="queued", snapshot_revision=None, error_code=None
        )

    async def _run_refresh(
        self,
        scope: CallerScope,
        expected: ExpectedBase,
        task_id: str,
        lease_owner: str,
        lease_epoch: int,
    ) -> None:
        heartbeat = asyncio.create_task(self._heartbeat(scope, task_id, lease_owner, lease_epoch))
        try:
            bindings = await self.bindings.current_bindings(scope)
            discovered = await self.discovery.discover(scope, bindings)
            outcome = await self.publisher.refresh(
                scope,
                request=RefreshRequest(
                    expected=expected,
                    discovered=discovered,
                    actor="api-refresh",
                    migration_approval_evidence=None,
                ),
            )
            await self.tasks.finish(
                scope,
                task_id=task_id,
                status="succeeded",
                snapshot_revision=outcome.head.snapshot_revision,
                lease_owner=lease_owner,
                lease_epoch=lease_epoch,
            )
        except McpControlPlaneError as error:
            await self._finish_failed(scope, task_id, error.code, lease_owner, lease_epoch)
        except Exception:
            await self._finish_failed(scope, task_id, "refresh_failed", lease_owner, lease_epoch)
        finally:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)

    async def _heartbeat(
        self,
        scope: CallerScope,
        task_id: str,
        lease_owner: str,
        lease_epoch: int,
    ) -> None:
        while True:
            await asyncio.sleep(self.heartbeat_interval)
            if not await self.tasks.renew(
                scope,
                task_id=task_id,
                lease_owner=lease_owner,
                lease_epoch=lease_epoch,
                lease_seconds=self.lease_seconds,
            ):
                return

    async def _finish_failed(
        self,
        scope: CallerScope,
        task_id: str,
        code: str,
        lease_owner: str,
        lease_epoch: int,
    ) -> None:
        await self.tasks.finish(
            scope,
            task_id=task_id,
            status="failed",
            snapshot_revision=None,
            error_code=code,
            lease_owner=lease_owner,
            lease_epoch=lease_epoch,
        )

    async def refresh_task(self, scope: CallerScope, task_id: str) -> RefreshTask | None:
        task = await self.tasks.load(scope, task_id)
        if task is None:
            return None
        return RefreshTask(
            task_id=task.task_id,
            status=task.status,
            snapshot_revision=task.snapshot_revision,
            error_code=task.error_code,
        )

    async def revoke_key(
        self,
        *,
        key_id: str,
        reason: str,
        evidence_ref: str,
        revocation_id: str | None,
    ) -> RevokedKey:
        key = await self.key_service.revoke(
            key_id,
            reason=reason,
            evidence_ref=evidence_ref,
            revocation_id=revocation_id or str(uuid4()),
        )
        events = await self.keys.replay(key_id, after_revision=key.key_revision - 1, limit=1)
        if not events:
            raise SigningKeyUnusable("revocation event is not visible")
        return RevokedKey(key=key, event=events[-1])

    async def replay_events(
        self, *, key_id: str, after_revision: int, limit: int
    ) -> tuple[KeyEvent, ...]:
        return await self.keys.replay(key_id, after_revision=after_revision, limit=limit)

    async def replace_bindings(
        self,
        scope: CallerScope,
        *,
        bindings: Sequence[SourceBinding],
        exposure_config_revision: int,
        alias_config_revision: int,
    ) -> int:
        writer = self.config if isinstance(self.config, ViewConfigWriter) else None
        if writer is None:
            raise ControlPlaneUnavailable()
        await self.bindings.replace_bindings(scope, bindings)
        await writer.replace_config(
            scope,
            ViewConfig(
                exposure_config_revision=exposure_config_revision,
                alias_config_revision=alias_config_revision,
            ),
        )
        return len(bindings)


def _head_epoch(head: ViewHead | None) -> int:
    return head.head_epoch if head is not None else 1
