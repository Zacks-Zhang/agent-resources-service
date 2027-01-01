from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from mcp.capability.capability_support import (
    NOW,
    key_pair,
    make_mapping,
    make_snapshot,
)

from ars.domains.mcp.application.candidate import (
    OriginalLocatorAliasPolicy,
    SigningContext,
    SnapshotCandidateBuilder,
)
from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.ports import (
    ExpectedBase,
    PublishOutcome,
    StoredSnapshot,
)
from ars.domains.mcp.application.publish import (
    CapabilityViewPublisher,
    PublisherSources,
    RefreshRequest,
)
from ars.domains.mcp.domain.catalog import (
    DiscoveredCapability,
    SourceBinding,
    SourceType,
)
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.keys import KeyState, SigningKey
from ars.domains.mcp.domain.overlay import AvailabilityReason
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import JwsSnapshotSigner

SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-1", workspace_id="ws-1")
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


class FixedClock:
    def now(self):
        return NOW


class FixedAliasPolicy:
    def public_name(self, *, binding_id: str, capability_kind, original_locator: str) -> str:
        return "alpha"


class FakeKeys:
    def __init__(self, key: SigningKey) -> None:
        self.key = key

    async def current_key(self, key_id: str):
        return self.key

    async def active_key(self, *, now: datetime):
        del now
        return self.key

    async def append_key(self, key, event, *, previous):
        raise AssertionError("not used")

    async def replay(self, key_id: str, *, after_revision: int, limit: int):
        return ()


class FakePrivateKeys:
    def __init__(self, private_jwk) -> None:
        self.private_jwk_value = private_jwk

    async def private_jwk(self, key_id: str, key_revision: int):
        return self.private_jwk_value


class FakeConfig:
    async def current_config(self, scope):
        return ViewConfig(exposure_config_revision=2, alias_config_revision=3)


class FakeBindings:
    async def current_bindings(self, scope):
        return (
            SourceBinding(
                binding_id="binding-1",
                binding_revision="1",
                source_type=SourceType.UPSTREAM_SERVER,
            ),
        )

    async def replace_bindings(self, scope, bindings):
        raise AssertionError("not used")


class FakeFacts:
    def __init__(self) -> None:
        self.calls: list[tuple[int, tuple[str, ...]]] = []

    async def current_facts(self, scope, snapshot_revision, mapping_ids):
        self.calls.append((snapshot_revision, tuple(mapping_ids)))
        return {
            mapping_id: MappingControlFacts(
                available=True,
                reason=AvailabilityReason.STATE_UNKNOWN,
                binding_control_revision=1,
                trust_view_revision=1,
                health_revision=1,
                observed_at=NOW,
            )
            for mapping_id in mapping_ids
        }


class FakeViews:
    def __init__(self, *, head=None, stored=None, outcome=None) -> None:
        self.head = head
        self.stored = stored
        self.outcome = outcome
        self.snapshot_publications = []
        self.overlay_publications = []

    async def load_head(self, scope):
        return self.head

    async def load_snapshot(self, scope, snapshot_revision: int):
        return self.stored

    async def load_overlay(self, scope, snapshot_revision: int, overlay_revision: int):
        return None

    async def publish_snapshot(self, scope, *, publication):
        self.snapshot_publications.append(publication)
        assert self.outcome is not None
        return self.outcome

    async def publish_overlay(self, scope, *, publication):
        self.overlay_publications.append(publication)
        assert self.outcome is not None
        return self.outcome


def _key() -> SigningKey:
    _, public = key_pair()
    return SigningKey(
        key_id="key-1",
        key_revision=1,
        public_key_jwk=dict(public),
        state=KeyState.ACTIVE,
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=1),
    )


def _publisher(views: FakeViews, *, aliases=None) -> CapabilityViewPublisher:
    private, _ = key_pair()
    builder = SnapshotCandidateBuilder(
        signing=SigningContext(
            keys=FakeKeys(_key()),
            private_keys=FakePrivateKeys(dict(private)),
            signer=JwsSnapshotSigner(),
            clock=FixedClock(),
        ),
        aliases=aliases or OriginalLocatorAliasPolicy(),
    )
    return CapabilityViewPublisher(
        views=views,
        sources=PublisherSources(bindings=FakeBindings(), config=FakeConfig()),
        facts=FakeFacts(),
        builder=builder,
    )


def _discovered(locator: str = "tool://alpha") -> DiscoveredCapability:
    return DiscoveredCapability(
        binding_id="binding-1",
        binding_revision="1",
        source_type=SourceType.UPSTREAM_SERVER,
        capability_kind=make_mapping().capability_kind,
        original_locator=locator,
        descriptor={"name": locator},
    )


def _outcome() -> PublishOutcome:
    return PublishOutcome(
        head=ViewHead(
            workspace_id="ws-1",
            head_epoch=1,
            snapshot_revision=1,
            snapshot_digest=DIGEST_A,
            overlay_revision=1,
            overlay_digest=DIGEST_B,
            basis_digest=DIGEST_A,
            updated_at=NOW,
            updated_by="admin",
        ),
        status="published",
    )


def _stored(mapping) -> StoredSnapshot:
    return StoredSnapshot(
        snapshot=make_snapshot([mapping]),
        mappings=(mapping,),
        alias_entries=(),
        migrations=(),
    )


@pytest.mark.asyncio
async def test_refresh_builds_and_publishes_a_signed_candidate() -> None:
    views = FakeViews(outcome=_outcome())
    publisher = _publisher(views)

    outcome = await publisher.refresh(
        SCOPE,
        request=RefreshRequest(
            expected=ExpectedBase(head_epoch=0, snapshot_revision=0, overlay_revision=0),
            discovered=(_discovered(),),
            actor="admin",
            migration_approval_evidence="ticket-1",
        ),
    )

    assert outcome.status == "published"
    assert len(views.snapshot_publications) == 1
    publication = views.snapshot_publications[0]
    assert publication.candidate.view_signature
    assert publication.expected.head_epoch == 0
    assert publication.actor == "admin"
    loaded = await publication.facts_factory(1)
    assert set(loaded) == {str(publication.candidate.mappings[0].mapping_id)}


@pytest.mark.asyncio
async def test_refresh_passes_the_previous_snapshot_for_migration_detection() -> None:
    old_mapping = make_mapping()
    stored = _stored(old_mapping)
    views = FakeViews(
        head=ViewHead(
            workspace_id="ws-1",
            head_epoch=1,
            snapshot_revision=1,
            snapshot_digest=stored.snapshot.snapshot_digest,
            overlay_revision=1,
            overlay_digest=DIGEST_B,
            basis_digest=DIGEST_A,
            updated_at=NOW,
            updated_by="admin",
        ),
        stored=stored,
        outcome=_outcome(),
    )
    publisher = _publisher(views, aliases=FixedAliasPolicy())

    await publisher.refresh(
        SCOPE,
        request=RefreshRequest(
            expected=ExpectedBase(head_epoch=1, snapshot_revision=1, overlay_revision=1),
            discovered=(_discovered(locator="tool://beta"),),
            actor="admin",
            migration_approval_evidence="ticket-1",
        ),
    )

    publication = views.snapshot_publications[0]
    assert len(publication.candidate.migrations) == 1
    migration = publication.candidate.migrations[0]
    assert migration.from_mapping_id == old_mapping.mapping_id
    assert migration.to_mapping_id == publication.candidate.mappings[0].mapping_id


@pytest.mark.asyncio
async def test_publish_overlay_uses_the_current_snapshot_mappings() -> None:
    mapping = make_mapping()
    views = FakeViews(stored=_stored(mapping), outcome=_outcome())
    publisher = _publisher(views)

    outcome = await publisher.publish_overlay(
        SCOPE,
        expected=ExpectedBase(head_epoch=1, snapshot_revision=1, overlay_revision=1),
        actor="admin",
    )

    assert outcome.status == "published"
    assert len(views.overlay_publications) == 1
    publication = views.overlay_publications[0]
    assert publication.snapshot_revision == 1
    await publication.facts_factory(1)
    assert publication.expected.head_epoch == 1


@pytest.mark.asyncio
async def test_publish_overlay_rejects_an_invisible_snapshot() -> None:
    publisher = _publisher(FakeViews(stored=None))

    with pytest.raises(CapabilityViewUnavailable):
        await publisher.publish_overlay(
            SCOPE,
            expected=ExpectedBase(head_epoch=1, snapshot_revision=1, overlay_revision=1),
            actor="admin",
        )


@pytest.mark.asyncio
async def test_refresh_fails_closed_when_the_head_snapshot_is_invisible() -> None:
    views = FakeViews(
        head=ViewHead(
            workspace_id="ws-1",
            head_epoch=1,
            snapshot_revision=1,
            snapshot_digest=DIGEST_A,
            overlay_revision=1,
            overlay_digest=DIGEST_B,
            basis_digest=DIGEST_A,
            updated_at=NOW,
            updated_by="admin",
        ),
        stored=None,
    )
    publisher = _publisher(views)

    with pytest.raises(CapabilityViewUnavailable):
        await publisher.refresh(
            SCOPE,
            request=RefreshRequest(
                expected=ExpectedBase(head_epoch=1, snapshot_revision=1, overlay_revision=1),
                discovered=(_discovered(),),
                actor="admin",
                migration_approval_evidence="ticket-1",
            ),
        )
