"""控制面应用层端口：发布、信任、控制事实与刷新任务。"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol, runtime_checkable

from ars.domains.mcp.domain.catalog import (
    AliasMapEntry,
    CapabilityMapping,
    CapabilitySnapshot,
    MappingMigration,
    SourceBinding,
)
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.keys import KeyEvent, SigningKey
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope


@dataclass(frozen=True, slots=True)
class ExpectedBase:
    """发布者观察到的 head 版本；任何一项不符都必须拒绝。"""

    head_epoch: int
    snapshot_revision: int
    overlay_revision: int


@dataclass(frozen=True, slots=True)
class SnapshotCandidate:
    """发现阶段产出的不可变候选；签名覆盖目录、AliasMap 与 key 版本。"""

    workspace_id: str
    schema_version: str
    mappings: tuple[CapabilityMapping, ...]
    alias_entries: tuple[AliasMapEntry, ...]
    migrations: tuple[MappingMigration, ...]
    snapshot_digest: str
    alias_map_digest: str
    source_set_digest: str
    signing_key_id: str
    signing_key_revision: int
    view_signature: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class StoredSnapshot:
    snapshot: CapabilitySnapshot
    mappings: tuple[CapabilityMapping, ...]
    alias_entries: tuple[AliasMapEntry, ...]
    migrations: tuple[MappingMigration, ...]


@dataclass(frozen=True, slots=True)
class PublishOutcome:
    head: ViewHead
    status: Literal["published", "unchanged", "discarded"]


ControlFactsFactory = Callable[[int], Awaitable[Mapping[str, MappingControlFacts]]]
"""在 head 行锁内按 snapshot revision 读取最新控制事实。"""


CandidateValidator = Callable[[SnapshotCandidate], Awaitable[None]]
"""在 head 行锁内验签、重算 digest 并确认签名 key 仍为 ACTIVE。"""


@dataclass(frozen=True, slots=True)
class SnapshotPublication:
    candidate: SnapshotCandidate
    expected: ExpectedBase
    actor: str
    facts_factory: ControlFactsFactory
    candidate_validator: CandidateValidator


@dataclass(frozen=True, slots=True)
class OverlayPublication:
    snapshot_revision: int
    expected: ExpectedBase
    actor: str
    facts_factory: ControlFactsFactory


@runtime_checkable
class CapabilityViewRepository(Protocol):
    async def load_head(self, scope: CallerScope) -> ViewHead | None: ...

    async def load_snapshot(
        self, scope: CallerScope, snapshot_revision: int
    ) -> StoredSnapshot | None: ...

    async def load_overlay(
        self, scope: CallerScope, snapshot_revision: int, overlay_revision: int
    ) -> RouteAvailabilityOverlay | None: ...

    async def publish_snapshot(
        self,
        scope: CallerScope,
        *,
        publication: SnapshotPublication,
    ) -> PublishOutcome: ...

    async def publish_overlay(
        self,
        scope: CallerScope,
        *,
        publication: OverlayPublication,
    ) -> PublishOutcome: ...


@runtime_checkable
class SigningKeyRepository(Protocol):
    async def current_key(self, key_id: str) -> SigningKey | None: ...

    async def active_key(self, *, now: datetime) -> SigningKey | None: ...

    async def append_key(
        self, key: SigningKey, event: KeyEvent, *, previous: SigningKey | None
    ) -> None: ...

    async def replay(
        self, key_id: str, *, after_revision: int, limit: int
    ) -> tuple[KeyEvent, ...]: ...


@runtime_checkable
class PrivateKeyProvider(Protocol):
    """按 key 版本取私钥；生产实现由 KMS/HSM 提供，本地仅测试用。"""

    async def private_jwk(self, key_id: str, key_revision: int) -> Mapping[str, object] | None: ...


@runtime_checkable
class ControlFactsPort(Protocol):
    async def current_facts(
        self, scope: CallerScope, snapshot_revision: int, mapping_ids: Sequence[str]
    ) -> Mapping[str, MappingControlFacts]: ...


@runtime_checkable
class BindingConfigRepository(Protocol):
    async def replace_bindings(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> None: ...

    async def current_bindings(self, scope: CallerScope) -> tuple[SourceBinding, ...]: ...


@dataclass(frozen=True, slots=True)
class RefreshTask:
    task_id: str
    status: Literal["queued", "running", "succeeded", "failed"]
    snapshot_revision: int | None
    error_code: str | None


@runtime_checkable
class RefreshTaskRepository(Protocol):
    async def create(
        self,
        scope: CallerScope,
        *,
        task_id: str,
        idempotency_key: str,
        lease_owner: str,
        lease_seconds: int,
    ) -> bool: ...

    async def finish(  # noqa: PLR0913 - refresh lease fencing contract fixed by planning §4.5.4
        self,
        scope: CallerScope,
        *,
        task_id: str,
        status: Literal["succeeded", "failed"],
        snapshot_revision: int | None,
        error_code: str | None = None,
        lease_owner: str,
        lease_epoch: int,
    ) -> bool: ...

    async def renew(
        self,
        scope: CallerScope,
        *,
        task_id: str,
        lease_owner: str,
        lease_epoch: int,
        lease_seconds: int,
    ) -> bool: ...

    async def load(self, scope: CallerScope, task_id: str) -> RefreshTask | None: ...

    async def load_by_key(self, scope: CallerScope, idempotency_key: str) -> RefreshTask | None: ...
