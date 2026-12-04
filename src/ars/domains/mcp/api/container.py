"""API 与应用服务之间的容器协议；由应用层适配器实现。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from ars.domains.mcp.application.config import ViewConfig, ViewConfigPort
from ars.domains.mcp.application.ports import (
    BindingConfigRepository,
    CapabilityViewRepository,
    ControlFactsPort,
    ExpectedBase,
    PrivateKeyProvider,
    PublishOutcome,
    RefreshTask,
    RefreshTaskRepository,
    SigningKeyRepository,
)
from ars.domains.mcp.application.publish import RefreshRequest
from ars.domains.mcp.application.view_service import OpenedCapabilityView
from ars.domains.mcp.domain.catalog import CapabilitySnapshot, SourceBinding
from ars.domains.mcp.domain.keys import KeyEvent, SigningKey
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.ports import Clock, DiscoveryPort, SnapshotSigner
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.view import ViewHandle


@dataclass(frozen=True, slots=True)
class HeadDiagnostics:
    """head 端点所需的控制事实 revision 与固定视图句柄。"""

    handle: ViewHandle
    binding_control_revisions: Mapping[str, int]
    trust_view_revision: int
    health_revision: int


@dataclass(frozen=True, slots=True)
class ViewDiagnostics:
    """一个固定组合视图的 snapshot、overlay 与句柄。"""

    handle: ViewHandle
    snapshot: CapabilitySnapshot
    overlay: RouteAvailabilityOverlay


@dataclass(frozen=True, slots=True)
class RevokedKey:
    key: SigningKey
    event: KeyEvent


@runtime_checkable
class McpControlPlaneServices(Protocol):
    """router 只依赖该协议；具体实现由应用服务适配器提供。"""

    async def head(self, scope: CallerScope) -> HeadDiagnostics: ...

    async def view(
        self, scope: CallerScope, *, snapshot_revision: int, overlay_revision: int
    ) -> ViewDiagnostics: ...

    async def start_refresh(
        self, scope: CallerScope, *, expected: ExpectedBase, idempotency_key: str | None
    ) -> RefreshTask: ...

    async def refresh_task(self, scope: CallerScope, task_id: str) -> RefreshTask | None: ...

    async def revoke_key(
        self,
        *,
        key_id: str,
        reason: str,
        evidence_ref: str,
        revocation_id: str | None,
    ) -> RevokedKey: ...

    async def replay_events(
        self, *, key_id: str, after_revision: int, limit: int
    ) -> tuple[KeyEvent, ...]: ...

    async def replace_bindings(
        self,
        scope: CallerScope,
        *,
        bindings: Sequence[SourceBinding],
        exposure_config_revision: int,
        alias_config_revision: int,
    ) -> int: ...


@runtime_checkable
class ViewConfigWriter(Protocol):
    """绑定管理端点同时写入视图配置 revision；由基础设施仓储实现。"""

    async def replace_config(self, scope: CallerScope, config: ViewConfig) -> None: ...


@dataclass(frozen=True, slots=True)
class ControlPlaneDependencies:
    """组装控制面应用服务所需的全部端口。"""

    views: CapabilityViewRepository
    keys: SigningKeyRepository
    tasks: RefreshTaskRepository
    bindings: BindingConfigRepository
    config: ViewConfigPort
    discovery: DiscoveryPort
    facts: ControlFactsPort
    signer: SnapshotSigner
    private_keys: PrivateKeyProvider
    clock: Clock


@runtime_checkable
class RefreshPublisher(Protocol):
    """刷新编排的最小协议；生产实现为 CapabilityViewPublisher。"""

    async def refresh(self, scope: CallerScope, *, request: RefreshRequest) -> PublishOutcome: ...


@runtime_checkable
class KeyLifecycle(Protocol):
    """撤销 key 的最小协议；生产实现为 SigningKeyService。"""

    async def revoke(
        self, key_id: str, *, reason: str, evidence_ref: str, revocation_id: str
    ) -> SigningKey: ...


@runtime_checkable
class ViewOpener(Protocol):
    """打开当前视图的最小协议；生产实现为 CapabilityViewService。"""

    async def open_capability_view(self, scope: CallerScope) -> OpenedCapabilityView: ...
