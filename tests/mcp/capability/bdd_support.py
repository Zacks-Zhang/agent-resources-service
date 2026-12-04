"""BDD 支撑：真实 PostgreSQL 仓储 + 真实应用服务 + 可控外部事实。"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from joserfc import jwk
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.mcp.application.candidate import (
    AliasPolicy,
    OriginalLocatorAliasPolicy,
    SigningContext,
    SnapshotCandidateBuilder,
)
from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.keys import KeyRegistration, SigningKeyService
from ars.domains.mcp.application.ports import (
    ExpectedBase,
    PublishOutcome,
    RefreshTaskRepository,
)
from ars.domains.mcp.application.publish import (
    CapabilityViewPublisher,
    PublisherSources,
    RefreshRequest,
)
from ars.domains.mcp.application.view_service import CapabilityViewService
from ars.domains.mcp.domain.catalog import (
    CapabilityKind,
    DiscoveredCapability,
    SourceBinding,
    SourceType,
)
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.keys import SigningKey
from ars.domains.mcp.domain.overlay import AvailabilityReason
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.ports import SnapshotSigner
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import JwsSnapshotSigner
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresCapabilityViewRepository,
    PostgresRefreshTaskRepository,
    PostgresSigningKeyRepository,
    PostgresViewConfigRepository,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


class StaticClock:
    def __init__(self, now: datetime = NOW) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now


@dataclass
class FakeControlFacts:
    entries: dict[str, MappingControlFacts] = field(default_factory=dict)
    calls: int = 0

    async def current_facts(
        self, scope: CallerScope, snapshot_revision: int, mapping_ids: Sequence[str]
    ) -> Mapping[str, MappingControlFacts]:
        self.calls += 1
        return {key: self.entries[key] for key in mapping_ids if key in self.entries}

    def set(
        self,
        mapping_id: str,
        *,
        available: bool = True,
        binding_control_revision: int = 1,
        trust_view_revision: int = 1,
        health_revision: int = 1,
    ) -> None:
        self.entries[mapping_id] = MappingControlFacts(
            available=available,
            reason=AvailabilityReason.STATE_UNKNOWN
            if not available
            else AvailabilityReason.UNBOUND,
            binding_control_revision=binding_control_revision,
            trust_view_revision=trust_view_revision,
            health_revision=health_revision,
            observed_at=NOW,
        )


@dataclass
class FakeDiscovery:
    items: tuple[DiscoveredCapability, ...] = ()

    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]:
        return self.items


@dataclass
class StaticPrivateKeys:
    entries: dict[tuple[str, int], Mapping[str, object]] = field(default_factory=dict)

    async def private_jwk(self, key_id: str, key_revision: int) -> Mapping[str, object] | None:
        return self.entries.get((key_id, key_revision))


@dataclass
class CapabilityStack:
    scope: CallerScope
    views: PostgresCapabilityViewRepository
    keys: PostgresSigningKeyRepository
    bindings: PostgresBindingConfigRepository
    config: PostgresViewConfigRepository
    tasks: RefreshTaskRepository
    key_service: SigningKeyService
    publisher: CapabilityViewPublisher
    view_service: CapabilityViewService
    facts: FakeControlFacts
    discovery: FakeDiscovery
    private_keys: StaticPrivateKeys
    clock: StaticClock
    signer: SnapshotSigner

    async def seed_key(self, key_id: str = "key-1") -> SigningKey:
        private, public = key_pair()
        key = await self.key_service.register(
            KeyRegistration(
                key_id=key_id,
                public_jwk=public,
                not_before=NOW - timedelta(days=1),
                not_after=NOW + timedelta(days=30),
                retire_at=None,
                evidence_ref="test:key-registration",
            )
        )
        self.private_keys.entries[(key_id, 1)] = private
        return key

    async def seed_workspace(
        self,
        bindings: Sequence[SourceBinding],
        *,
        exposure_config_revision: int = 1,
        alias_config_revision: int = 1,
    ) -> None:
        await self.bindings.replace_bindings(self.scope, bindings)
        await self.config.replace_config(
            self.scope,
            ViewConfig(exposure_config_revision, alias_config_revision),
        )

    async def head(self) -> ViewHead | None:
        return await self.views.load_head(self.scope)

    async def refresh(
        self,
        *,
        expected: ExpectedBase | None = None,
        actor: str = "tester",
        discovered: Sequence[DiscoveredCapability] | None = None,
    ) -> PublishOutcome:
        head = await self.head()
        base = expected or (
            ExpectedBase(head.head_epoch, head.snapshot_revision, head.overlay_revision)
            if head
            else ExpectedBase(0, 0, 0)
        )
        return await self.publisher.refresh(
            self.scope,
            request=RefreshRequest(
                expected=base,
                discovered=self.discovery.items if discovered is None else discovered,
                actor=actor,
                migration_approval_evidence="test:migration-approval",
            ),
        )

    async def publish_overlay(
        self, *, expected: ExpectedBase | None = None, actor: str = "tester"
    ) -> PublishOutcome:
        head = await self.head()
        assert head is not None
        base = expected or ExpectedBase(
            head.head_epoch, head.snapshot_revision, head.overlay_revision
        )
        return await self.publisher.publish_overlay(self.scope, expected=base, actor=actor)


def key_pair() -> tuple[dict[str, str], dict[str, str]]:
    key = jwk.generate_key("OKP", "Ed25519")
    private = cast(dict[str, str], key.as_dict(private=True))
    public = cast(dict[str, str], key.as_dict(private=False))
    return private, public


def make_stack(
    scope: CallerScope,
    factory: async_sessionmaker[Any],
    *,
    aliases: AliasPolicy | None = None,
) -> CapabilityStack:
    views = PostgresCapabilityViewRepository(factory)
    keys = PostgresSigningKeyRepository(factory)
    bindings = PostgresBindingConfigRepository(factory)
    config = PostgresViewConfigRepository(factory)
    tasks = PostgresRefreshTaskRepository(factory)
    clock = StaticClock()
    facts = FakeControlFacts()
    private_keys = StaticPrivateKeys()
    signer = JwsSnapshotSigner()
    key_service = SigningKeyService(keys=keys, clock=clock)
    builder = SnapshotCandidateBuilder(
        signing=SigningContext(keys, private_keys, signer, clock),
        aliases=aliases or OriginalLocatorAliasPolicy(),
    )
    publisher = CapabilityViewPublisher(
        views=views,
        sources=PublisherSources(bindings, config),
        facts=facts,
        builder=builder,
    )
    view_service = CapabilityViewService(views=views, keys=keys, signer=signer, clock=clock)
    return CapabilityStack(
        scope=scope,
        views=views,
        keys=keys,
        bindings=bindings,
        config=config,
        tasks=tasks,
        key_service=key_service,
        publisher=publisher,
        view_service=view_service,
        facts=facts,
        discovery=FakeDiscovery(),
        private_keys=private_keys,
        clock=clock,
        signer=signer,
    )


class LoopRunner:
    """为同步 BDD 步骤提供一个持久事件循环，仓储与连接始终在同一循环内。"""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._engines: list[Any] = []

    def run(self, coroutine: Any) -> Any:
        return self.loop.run_until_complete(coroutine)

    def stack(
        self, postgres: Any, scope: CallerScope, *, aliases: AliasPolicy | None = None
    ) -> CapabilityStack:
        async def build() -> CapabilityStack:
            engine = self.engine(postgres, "mcp_app")
            return make_stack(
                scope, async_sessionmaker(engine, expire_on_commit=False), aliases=aliases
            )

        return self.run(build())

    def engine(self, postgres: Any, user: str = "ars_admin") -> Any:
        engine = create_async_engine(postgres.url(user), poolclass=NullPool)
        self._engines.append(engine)
        return engine

    def close(self) -> None:
        async def dispose() -> None:
            for engine in self._engines:
                await engine.dispose()

        self.run(dispose())
        self.loop.close()


def discovered(
    *,
    binding_id: str = "binding-1",
    binding_revision: str = "1",
    locator: str = "tool://alpha",
    kind: CapabilityKind = CapabilityKind.TOOL,
) -> DiscoveredCapability:
    return DiscoveredCapability(
        binding_id=binding_id,
        binding_revision=binding_revision,
        source_type=SourceType.UPSTREAM_SERVER,
        capability_kind=kind,
        original_locator=locator,
        descriptor={"name": locator},
    )


def binding(binding_id: str = "binding-1", revision: str = "1") -> SourceBinding:
    return SourceBinding(binding_id, revision, SourceType.UPSTREAM_SERVER)
