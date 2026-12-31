"""能力视图仓储：原子发布、CAS、overlay 与 RLS 隔离（真实 PostgreSQL）。"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import timedelta, timezone
from uuid import UUID

import pytest
from mcp.capability.capability_support import MappingSpec, make_mapping, make_snapshot
from mcp.capability.infrastructure_support import (
    NOW,
    OTHER_SCOPE,
    SCOPE,
    accept_candidate,
    bindings,
    candidate,
    control_facts,
    facts_factory,
    mappings,
    source_digest,
)
from sqlalchemy import text

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.ports import (
    ExpectedBase,
    OverlayPublication,
    PublishOutcome,
    SnapshotPublication,
)
from ars.domains.mcp.domain.catalog import MappingMigration
from ars.domains.mcp.domain.errors import (
    AliasConflict,
    CapabilityViewChanged,
    ExpectedBaseMismatch,
    OverlayIncomplete,
)
from ars.domains.mcp.domain.identity import OverlayBasis
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.overlay_builder import OverlayRequest, build_overlay
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresCapabilityViewRepository,
    PostgresViewConfigRepository,
)
from ars.domains.mcp.infrastructure._view_rows import validate_overlay

MAPPING_COUNT = 2
SECOND_EPOCH = 2
SECOND_OVERLAY = 2
OFFSET_FACTS_REVISION = 5
TZ_PLUS_8 = timezone(timedelta(hours=8))


@pytest.fixture
def repository(mcp_postgres):
    return PostgresCapabilityViewRepository(mcp_postgres.app_factory)


@pytest.fixture
def binding_repository(mcp_postgres):
    return PostgresBindingConfigRepository(mcp_postgres.app_factory)


async def publish(repository, *, candidate_value=None, expected=None, facts=None):
    return await repository.publish_snapshot(
        SCOPE,
        publication=SnapshotPublication(
            candidate=candidate_value or candidate(),
            expected=expected or ExpectedBase(0, 0, 0),
            actor="tester",
            facts_factory=facts or facts_factory(),
            candidate_validator=accept_candidate,
        ),
    )


async def seed_bindings(binding_repository, binding_set=None) -> None:
    await binding_repository.replace_bindings(SCOPE, binding_set or bindings())


def offset_facts_factory():
    facts = {
        key: replace(value, observed_at=value.observed_at.astimezone(TZ_PLUS_8))
        for key, value in control_facts(mappings(), revision=OFFSET_FACTS_REVISION).items()
    }

    async def factory(snapshot_revision: int):
        del snapshot_revision
        return facts

    return factory


@pytest.mark.asyncio
async def test_publish_persists_snapshot_alias_overlay_and_head(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    outcome = await publish(repository)
    assert outcome.status == "published"
    head = await repository.load_head(SCOPE)
    assert head is not None
    assert (head.head_epoch, head.snapshot_revision, head.overlay_revision) == (1, 1, 1)
    stored = await repository.load_snapshot(SCOPE, 1)
    assert stored is not None
    assert len(stored.mappings) == MAPPING_COUNT
    assert len(stored.alias_entries) == MAPPING_COUNT
    assert stored.snapshot.snapshot_digest == candidate().snapshot_digest
    overlay = await repository.load_overlay(SCOPE, 1, 1)
    assert overlay is not None
    assert overlay.mapping_count == MAPPING_COUNT
    assert all(entry.available for entry in overlay.entries)
    assert head.overlay_digest == overlay.overlay_digest


@pytest.mark.asyncio
async def test_concurrent_publish_has_one_winner(clean_mcp, repository, binding_repository) -> None:
    await seed_bindings(binding_repository)
    results = await asyncio.gather(
        publish(repository),
        publish(repository),
        return_exceptions=True,
    )
    wins = [item for item in results if isinstance(item, PublishOutcome)]
    losses = [item for item in results if isinstance(item, ExpectedBaseMismatch)]
    assert len(wins) == 1
    assert len(losses) == 1
    head = await repository.load_head(SCOPE)
    assert head is not None and head.head_epoch == 1


@pytest.mark.asyncio
async def test_expected_base_mismatch_preserves_every_byte(
    clean_mcp, repository, binding_repository, mcp_postgres
) -> None:
    await seed_bindings(binding_repository)
    await publish(repository)
    before = await repository.load_snapshot(SCOPE, 1)
    async with mcp_postgres.app_factory() as session:
        counts_before = await _counts(session)
    with pytest.raises(ExpectedBaseMismatch):
        await publish(repository, expected=ExpectedBase(0, 0, 0))
    after = await repository.load_snapshot(SCOPE, 1)
    assert after is not None and before is not None
    assert after.snapshot == before.snapshot
    assert after.mappings == before.mappings
    async with mcp_postgres.app_factory() as session:
        assert await _counts(session) == counts_before


async def _counts(session) -> dict[str, int]:
    result = await session.execute(
        text(
            """
            SELECT
              (SELECT count(*) FROM mcp.capability_snapshots) AS snapshots,
              (SELECT count(*) FROM mcp.capability_mappings) AS mappings,
              (SELECT count(*) FROM mcp.alias_map_entries) AS aliases,
              (SELECT count(*) FROM mcp.route_availability_overlays) AS overlays,
              (SELECT count(*) FROM mcp.capability_view_heads) AS heads
            """
        )
    )
    row = result.mappings().one()
    return {key: int(row[key]) for key in row}


@pytest.mark.asyncio
async def test_binding_change_rejects_stale_candidate(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    stale = candidate()
    await binding_repository.replace_bindings(SCOPE, bindings(revision="2"))
    with pytest.raises(CapabilityViewChanged):
        await publish(repository, candidate_value=stale)
    assert await repository.load_head(SCOPE) is None


@pytest.mark.asyncio
async def test_alias_map_must_cover_every_mapping(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    partial = candidate(aliases=())
    with pytest.raises(OverlayIncomplete):
        await publish(repository, candidate_value=partial)
    assert await repository.load_head(SCOPE) is None


@pytest.mark.asyncio
async def test_duplicate_public_alias_is_rejected_by_storage(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    duplicate = make_mapping(MappingSpec(original_locator="tool://gamma", public_name="alpha"))
    conflicting = candidate(mapping_set=(mappings()[0], duplicate))
    with pytest.raises(AliasConflict):
        await publish(repository, candidate_value=conflicting)
    assert await repository.load_head(SCOPE) is None


@pytest.mark.asyncio
async def test_incomplete_overlay_is_rejected_before_write(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    await publish(repository)
    snapshot = make_snapshot(mappings())
    complete = build_overlay(
        OverlayRequest(
            workspace_id=SCOPE.workspace_id,
            snapshot_revision=1,
            mappings=mappings(),
            facts={},
            basis=OverlayBasis(
                binding_control_revisions={}, trust_view_revision=0, health_revision=0
            ),
            now=NOW,
        )
    )
    partial = RouteAvailabilityOverlay(
        workspace_id=SCOPE.workspace_id,
        snapshot_revision=1,
        overlay_revision=2,
        overlay_digest=complete.overlay_digest,
        basis_digest=complete.basis_digest,
        mapping_count=1,
        entries=complete.entries[:1],
        created_at=NOW,
    )
    with pytest.raises(OverlayIncomplete):
        validate_overlay(snapshot, partial)


@pytest.mark.asyncio
async def test_overlay_same_digest_is_unchanged(clean_mcp, repository, binding_repository) -> None:
    await seed_bindings(binding_repository)
    await publish(repository, facts=facts_factory(revision=5))
    head = await repository.load_head(SCOPE)
    assert head is not None
    outcome = await repository.publish_overlay(
        SCOPE,
        publication=OverlayPublication(
            snapshot_revision=1,
            expected=ExpectedBase(1, 1, 1),
            actor="tester",
            facts_factory=facts_factory(revision=5),
        ),
    )
    assert outcome.status == "unchanged"
    assert outcome.head == head
    assert await repository.load_head(SCOPE) == head


@pytest.mark.asyncio
async def test_publish_overlay_matches_identical_instant_across_offsets(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    await publish(repository, facts=facts_factory(revision=OFFSET_FACTS_REVISION))
    head = await repository.load_head(SCOPE)
    assert head is not None
    outcome = await repository.publish_overlay(
        SCOPE,
        publication=OverlayPublication(
            snapshot_revision=1,
            expected=ExpectedBase(1, 1, 1),
            actor="tester",
            facts_factory=offset_facts_factory(),
        ),
    )
    assert outcome.status == "unchanged"
    assert outcome.head == head
    assert await repository.load_head(SCOPE) == head


@pytest.mark.asyncio
async def test_overlay_with_lower_input_revision_is_discarded(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    await publish(repository, facts=facts_factory(revision=5))
    head = await repository.load_head(SCOPE)
    outcome = await repository.publish_overlay(
        SCOPE,
        publication=OverlayPublication(
            snapshot_revision=1,
            expected=ExpectedBase(1, 1, 1),
            actor="tester",
            facts_factory=facts_factory(revision=4),
        ),
    )
    assert outcome.status == "discarded"
    assert outcome.head == head
    assert await repository.load_head(SCOPE) == head


@pytest.mark.asyncio
async def test_overlay_with_newer_facts_publishes_new_revision(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    await publish(repository, facts=facts_factory(revision=5))
    outcome = await repository.publish_overlay(
        SCOPE,
        publication=OverlayPublication(
            snapshot_revision=1,
            expected=ExpectedBase(1, 1, 1),
            actor="tester",
            facts_factory=facts_factory(revision=6),
        ),
    )
    assert outcome.status == "published"
    assert outcome.head.head_epoch == SECOND_EPOCH
    assert outcome.head.snapshot_revision == 1
    assert outcome.head.overlay_revision == SECOND_OVERLAY
    assert await repository.load_overlay(SCOPE, 1, SECOND_OVERLAY) is not None


@pytest.mark.asyncio
async def test_cross_caller_reads_are_indistinguishable(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    await publish(repository)
    assert await repository.load_head(OTHER_SCOPE) is None
    assert await repository.load_snapshot(OTHER_SCOPE, 1) is None
    assert await repository.load_overlay(OTHER_SCOPE, 1, 1) is None


@pytest.mark.asyncio
async def test_migration_records_are_stored_with_the_snapshot(
    clean_mcp, repository, binding_repository
) -> None:
    await seed_bindings(binding_repository)
    mapping_set = mappings()
    migration = MappingMigration(
        from_mapping_id=UUID("00000000-0000-0000-0000-000000000001"),
        to_mapping_id=mapping_set[0].mapping_id,
        reason="upstream locator changed",
        approval_evidence="approval-1",
        effective_snapshot_revision=1,
    )
    await publish(repository, candidate_value=candidate(migrations=(migration,)))
    stored = await repository.load_snapshot(SCOPE, 1)
    assert stored is not None
    assert stored.migrations == (migration,)


@pytest.mark.asyncio
async def test_view_config_change_invalidates_candidate(
    clean_mcp, repository, binding_repository, mcp_postgres
) -> None:
    await seed_bindings(binding_repository)
    stale = candidate(config=ViewConfig(exposure_config_revision=0, alias_config_revision=0))
    config_repository = PostgresViewConfigRepository(mcp_postgres.app_factory)
    await config_repository.replace_config(
        SCOPE, ViewConfig(exposure_config_revision=2, alias_config_revision=0)
    )
    with pytest.raises(CapabilityViewChanged):
        await publish(repository, candidate_value=stale)
    assert await repository.load_head(SCOPE) is None
    changed = source_digest(config=ViewConfig(exposure_config_revision=2, alias_config_revision=0))
    assert changed != stale.source_set_digest
