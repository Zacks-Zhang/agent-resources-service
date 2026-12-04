"""控制面端口：发现、签名、存储与时钟。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Protocol, runtime_checkable

from .catalog import CapabilitySnapshot, DiscoveredCapability, SourceBinding
from .head import ViewHead
from .keys import SigningKey
from .scope import CallerScope
from .signing import VerifiedEnvelope


@runtime_checkable
class DiscoveryPort(Protocol):
    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]: ...


@runtime_checkable
class SnapshotSigner(Protocol):
    def sign(
        self,
        payload: bytes,
        *,
        key_id: str,
        key_revision: int,
        private_jwk: Mapping[str, object],
    ) -> str: ...

    def verify(
        self,
        compact: str,
        *,
        snapshot: CapabilitySnapshot,
        key: SigningKey,
        now: datetime,
    ) -> VerifiedEnvelope: ...


@runtime_checkable
class SigningKeyRepository(Protocol):
    async def current_key(self, key_id: str) -> SigningKey | None: ...


@runtime_checkable
class CapabilityViewRepository(Protocol):
    async def load_head(self, scope: CallerScope) -> ViewHead | None: ...


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime: ...
