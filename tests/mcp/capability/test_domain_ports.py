from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

from capability_support import NOW

from ars.domains.mcp.domain.catalog import CapabilitySnapshot, DiscoveredCapability, SourceBinding
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.keys import SigningKey
from ars.domains.mcp.domain.ports import (
    CapabilityViewRepository,
    Clock,
    DiscoveryPort,
    SigningKeyRepository,
    SnapshotSigner,
)
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import VerifiedEnvelope


class FakeDiscovery:
    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]:
        return ()


class FakeSigner:
    def sign(
        self,
        payload: bytes,
        *,
        key_id: str,
        key_revision: int,
        private_jwk: Mapping[str, object],
    ) -> str:
        return ""

    def verify(
        self,
        compact: str,
        *,
        snapshot: CapabilitySnapshot,
        key: SigningKey,
        now: datetime,
    ) -> VerifiedEnvelope:
        raise NotImplementedError


class FakeKeys:
    async def current_key(self, key_id: str) -> SigningKey | None:
        return None


class FakeViews:
    async def load_head(self, scope: CallerScope) -> ViewHead | None:
        return None


class FakeClock:
    def now(self) -> datetime:
        return NOW


def test_runtime_checkable_ports() -> None:
    assert isinstance(FakeDiscovery(), DiscoveryPort)
    assert isinstance(FakeSigner(), SnapshotSigner)
    assert isinstance(FakeKeys(), SigningKeyRepository)
    assert isinstance(FakeViews(), CapabilityViewRepository)
    assert isinstance(FakeClock(), Clock)
    assert not isinstance(object(), DiscoveryPort)
    assert not isinstance(object(), SnapshotSigner)
