"""Feature: MCP capability view control plane（真实 PostgreSQL）。"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from bdd_support import CapabilityStack, FakeDiscovery, LoopRunner, binding, discovered
from capability_support import MappingSpec, make_mapping, make_snapshot
from mcp.capability.runtime import McpPostgres, caller_transaction
from pytest_bdd import given, then, when
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.domains.mcp.application.ports import ExpectedBase
from ars.domains.mcp.application.trust_epoch import CursorValidator, TrustEpochRegistry
from ars.domains.mcp.domain.catalog import CapabilityKind
from ars.domains.mcp.domain.errors import (
    AliasConflict,
    ExpectedBaseMismatch,
    OverlayIncomplete,
    SigningKeyUnusable,
    SourceLocatorDuplicate,
)
from ars.domains.mcp.domain.overlay import (
    AvailabilityReason,
    RouteAvailabilityEntry,
    RouteAvailabilityOverlay,
    validate_overlay_completeness,
)
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.infrastructure import (
    CapabilityViewEventConsumer,
    CapabilityViewEventLog,
    CapabilityViewEventRelay,
)
from ars.kernel.events import DeliveryStatus, StoredEvent

OVERLAY_EPOCH = 2
INVALID_OVERLAY_CASES = 3
SECOND_REVISION = 2
THIRD_REVISION = 3
CONSUMER_NAME = "capability-view-projection"
CURSOR_SEQ = 2
SECOND_WORKSPACE = CallerScope("tenant-1", "caller-a", "ws-2")

OVERLAY_EPOCH = 2
INVALID_OVERLAY_CASES = 3
SECOND_REVISION = 2
THIRD_REVISION = 3


@pytest.fixture
def runner(clean_mcp: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


@pytest.fixture
def capability_state() -> dict[str, Any]:
    return {}


def _scope(caller: str = "caller-a") -> CallerScope:
    return CallerScope("tenant-1", caller, "ws-1")


def _counts(runner: LoopRunner, mcp_postgres: McpPostgres) -> dict[str, int]:
    engine = runner.engine(mcp_postgres)

    async def count() -> dict[str, int]:
        rows = {}
        async with engine.connect() as connection:
            for table in (
                "capability_snapshots",
                "capability_mappings",
                "alias_map_entries",
                "route_availability_overlays",
                "route_availability_entries",
                "capability_view_heads",
            ):
                value = await connection.execute(text(f"SELECT count(*) FROM mcp.{table}"))
                rows[table] = int(value.scalar_one())
        return rows

    return runner.run(count())


def _published_stack(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> CapabilityStack:
    stack = capability_state.get("stack")
    if stack is None:
        stack = runner.stack(mcp_postgres, _scope())
        capability_state["stack"] = stack
    return stack


@given("a workspace with a bound upstream server and an active signing key")
def workspace_with_key(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery = FakeDiscovery((discovered(),))
    capability_state["stack"] = stack


@when("the capability snapshot is refreshed from the discovered catalog")
def refresh_snapshot(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    capability_state["outcome"] = runner.run(capability_state["stack"].refresh())


@then("the head points at the new snapshot and overlay revisions")
def head_points_at_new_revisions(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    head = runner.run(capability_state["stack"].head())
    assert head is not None
    assert (head.head_epoch, head.snapshot_revision, head.overlay_revision) == (1, 1, 1)


@then("the snapshot digest, alias map digest and overlay digest are verifiable")
def digests_are_verifiable(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    view = runner.run(stack.view_service.open_capability_view(_scope()))
    assert view.handle.signature_valid is True
    assert view.handle.usable is True
    assert view.snapshot.snapshot_digest == view.handle.snapshot_digest
    assert view.snapshot.alias_map_digest
    assert view.overlay.overlay_digest == view.handle.overlay_digest
    assert view.overlay.mapping_count == len(view.snapshot.mappings)


@then("every mapping has exactly one explicit overlay row")
def one_overlay_row_per_mapping(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    view = runner.run(capability_state["stack"].view_service.open_capability_view(_scope()))
    identifiers = [entry.mapping_id for entry in view.overlay.entries]
    assert len(identifiers) == len(set(identifiers)) == len(view.snapshot.mappings)
    assert set(identifiers) == {mapping.mapping_id for mapping in view.snapshot.mappings}
    assert all(entry.available is False for entry in view.overlay.entries)


@given("two runtime instances refresh the same workspace concurrently")
def two_instances(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    first = runner.stack(mcp_postgres, _scope())
    second = runner.stack(mcp_postgres, _scope())

    async def seed() -> None:
        await first.seed_workspace([binding()])
        await first.seed_key("key-1")

    runner.run(seed())
    first.discovery = FakeDiscovery((discovered(),))
    second.discovery = FakeDiscovery((discovered(),))
    second.private_keys.entries.update(first.private_keys.entries)
    capability_state["first"], capability_state["second"] = first, second


@when("both publications commit against the same expected base")
def both_publish(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    base = ExpectedBase(0, 0, 0)

    async def publish() -> list[Any]:
        return list(
            await asyncio.gather(
                capability_state["first"].refresh(expected=base),
                capability_state["second"].refresh(expected=base),
                return_exceptions=True,
            )
        )

    capability_state["results"] = runner.run(publish())


@then("exactly one head epoch advance is observed")
def single_winner(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    head = runner.run(capability_state["first"].head())
    assert head is not None and head.head_epoch == 1
    failures = [
        item for item in capability_state["results"] if isinstance(item, ExpectedBaseMismatch)
    ]
    successes = [
        item for item in capability_state["results"] if not isinstance(item, BaseException)
    ]
    assert len(failures) == 1 and len(successes) == 1


@then("the loser keeps the winner's head and can rebuild from it")
def loser_rebuilds(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    failed_second = isinstance(capability_state["results"][1], ExpectedBaseMismatch)
    loser = capability_state["second"] if failed_second else capability_state["first"]
    outcome = runner.run(loser.refresh())
    assert outcome.head.head_epoch == OVERLAY_EPOCH


@given("a published capability view head")
def published_head(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = _published_stack(runner, mcp_postgres, capability_state)

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery = FakeDiscovery((discovered(),))
    runner.run(stack.refresh())
    capability_state["stack"] = stack


@when("a refresh is published with a stale expected base")
def stale_refresh(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    try:
        runner.run(capability_state["stack"].refresh(expected=ExpectedBase(0, 0, 0)))
    except ExpectedBaseMismatch as error:
        capability_state["stale_error"] = error


@then("the publication is rejected as expected base mismatch")
def rejected_as_expected_base_mismatch(capability_state: dict[str, Any]) -> None:
    assert isinstance(capability_state.get("stale_error"), ExpectedBaseMismatch)


@then("the previous snapshot, alias map, overlay and head bytes are unchanged")
def bytes_unchanged(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack: CapabilityStack = capability_state["stack"]
    head = runner.run(stack.head())
    assert head is not None and head.head_epoch == 1
    stored = runner.run(stack.views.load_snapshot(_scope(), 1))
    overlay = runner.run(stack.views.load_overlay(_scope(), 1, 1))
    assert stored is not None and overlay is not None
    counts = _counts(runner, mcp_postgres)
    assert counts["capability_snapshots"] == 1
    assert counts["route_availability_overlays"] == 1
    assert counts["capability_view_heads"] == 1


@given("a discovered catalog where two bindings expose the same public alias")
def alias_conflict_catalog(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def seed() -> None:
        await stack.seed_workspace([binding("binding-1"), binding("binding-2")])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery = FakeDiscovery(
        (discovered(binding_id="binding-1"), discovered(binding_id="binding-2"))
    )
    capability_state["stack"] = stack


@given("a discovered catalog with a duplicate locator in one binding and kind")
def duplicate_locator_catalog(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery = FakeDiscovery((discovered(), discovered()))
    capability_state["stack"] = stack


@when("the snapshot is published")
def publish_snapshot(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    try:
        runner.run(capability_state["stack"].refresh())
    except (AliasConflict, SourceLocatorDuplicate) as error:
        capability_state["error"] = error


@then("the publication is rejected as alias conflict")
def rejected_as_alias_conflict(capability_state: dict[str, Any]) -> None:
    assert isinstance(capability_state.get("error"), AliasConflict)


@then("the publication is rejected as a duplicate source locator")
def rejected_as_duplicate(capability_state: dict[str, Any]) -> None:
    assert isinstance(capability_state.get("error"), SourceLocatorDuplicate)


@then("no snapshot, alias map or overlay bytes are written and the head is unchanged")
def nothing_written(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    assert runner.run(capability_state["stack"].head()) is None
    counts = _counts(runner, mcp_postgres)
    assert counts["capability_snapshots"] == 0
    assert counts["alias_map_entries"] == 0
    assert counts["route_availability_overlays"] == 0


@given("a published mapping for one upstream capability")
def published_mapping(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery = FakeDiscovery((discovered(),))
    runner.run(stack.refresh())
    stored = runner.run(stack.views.load_snapshot(_scope(), 1))
    assert stored is not None
    capability_state["stack"] = stack
    capability_state["first_mapping"] = stored.mappings[0].mapping_id


@when("the same capability is refreshed with a newer binding revision")
def newer_binding_revision(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]

    async def refresh() -> None:
        await stack.seed_workspace([binding(revision="2")])
        stack.discovery = FakeDiscovery((discovered(binding_revision="2"),))
        await stack.refresh()

    runner.run(refresh())
    stored = runner.run(stack.views.load_snapshot(_scope(), 2))
    assert stored is not None
    capability_state["second_mapping"] = stored.mappings[0].mapping_id


@then("the mapping id is unchanged")
def mapping_id_unchanged(capability_state: dict[str, Any]) -> None:
    assert capability_state["first_mapping"] == capability_state["second_mapping"]


@then("a changed upstream locator derives a new mapping id with a migration record")
def locator_change_creates_migration(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    class FixedAlias:
        def public_name(
            self, *, binding_id: str, capability_kind: CapabilityKind, original_locator: str
        ) -> str:
            return "tool://alpha"

    stack = runner.stack(mcp_postgres, _scope(), aliases=FixedAlias())
    stack.private_keys.entries.update(capability_state["stack"].private_keys.entries)

    async def refresh() -> None:
        stack.discovery = FakeDiscovery((discovered(binding_revision="2", locator="tool://beta"),))
        await stack.refresh()

    runner.run(refresh())
    head = runner.run(stack.head())
    assert head is not None
    stored = runner.run(stack.views.load_snapshot(_scope(), head.snapshot_revision))
    assert stored is not None
    new_mapping = stored.mappings[0].mapping_id
    assert new_mapping != capability_state["first_mapping"]
    assert stored.migrations
    assert stored.migrations[0].from_mapping_id == capability_state["first_mapping"]
    assert stored.migrations[0].to_mapping_id == new_mapping


@when("the binding is replaced by a new binding exposing the same capability")
def binding_replaced(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]

    async def refresh() -> None:
        await stack.seed_workspace([binding("binding-2")])
        stack.discovery = FakeDiscovery((discovered(binding_id="binding-2"),))
        await stack.refresh()

    runner.run(refresh())
    stored = runner.run(stack.views.load_snapshot(_scope(), 2))
    assert stored is not None
    capability_state["replacement_snapshot"] = stored


@then("a binding replacement migration from the old mapping id to the new mapping id is stored")
def binding_replacement_migration_stored(capability_state: dict[str, Any]) -> None:
    stored = capability_state["replacement_snapshot"]
    new_mapping = stored.mappings[0].mapping_id
    assert new_mapping != capability_state["first_mapping"]
    assert len(stored.migrations) == 1
    migration = stored.migrations[0]
    assert migration.from_mapping_id == capability_state["first_mapping"]
    assert migration.to_mapping_id == new_mapping
    assert migration.reason == "binding_replaced"
    assert migration.effective_snapshot_revision == SECOND_REVISION
    assert migration.approval_evidence == "test:migration-approval"


@given("a snapshot with three mappings")
def three_mappings(capability_state: dict[str, Any]) -> None:
    mappings = [
        make_mapping(
            MappingSpec(original_locator=f"tool://alpha-{index}", public_name=f"a-{index}")
        )
        for index in range(INVALID_OVERLAY_CASES)
    ]
    capability_state["snapshot"] = make_snapshot(mappings)


@when("an overlay is published with a missing row, a duplicate row or a wrong count")
def invalid_overlays(capability_state: dict[str, Any]) -> None:
    snapshot = capability_state["snapshot"]
    entry = RouteAvailabilityEntry(
        mapping_id=snapshot.mappings[0].mapping_id,
        available=False,
        reason=AvailabilityReason.STATE_UNKNOWN,
        binding_control_revision=0,
        trust_view_revision=0,
        health_revision=0,
        observed_at=snapshot.created_at,
    )
    errors = []
    for entries, count in (((entry,), INVALID_OVERLAY_CASES), ((entry, entry), 2), ((entry,), 1)):
        try:
            overlay = RouteAvailabilityOverlay(
                workspace_id=snapshot.workspace_id,
                snapshot_revision=snapshot.snapshot_revision,
                overlay_revision=1,
                overlay_digest="sha256:" + "a" * 64,
                basis_digest="sha256:" + "b" * 64,
                mapping_count=count,
                entries=entries,
                created_at=snapshot.created_at,
            )
            validate_overlay_completeness(snapshot, overlay)
        except OverlayIncomplete as error:
            errors.append(error)
    assert len(errors) == INVALID_OVERLAY_CASES
    capability_state["overlay_errors"] = errors


@then("the publication is rejected as overlay incomplete")
def rejected_as_overlay_incomplete(capability_state: dict[str, Any]) -> None:
    assert len(capability_state["overlay_errors"]) == INVALID_OVERLAY_CASES


@when("a route state change publishes a new complete overlay for the current snapshot")
def overlay_only_publish(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    view = runner.run(stack.view_service.open_capability_view(_scope()))
    mapping = view.snapshot.mappings[0]
    stack.facts.set(str(mapping.mapping_id), available=False, binding_control_revision=2)
    capability_state["overlay_outcome"] = runner.run(stack.publish_overlay())


@then("the head epoch advances and the snapshot revision is unchanged")
def overlay_advances_head(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    head = runner.run(capability_state["stack"].head())
    assert head is not None
    assert (head.head_epoch, head.snapshot_revision, head.overlay_revision) == (
        OVERLAY_EPOCH,
        1,
        OVERLAY_EPOCH,
    )


@then("a candidate with an input revision below the applied basis is discarded")
def low_revision_discarded(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    view = runner.run(stack.view_service.open_capability_view(_scope()))
    mapping_id_text = str(view.snapshot.mappings[0].mapping_id)
    stack.facts.set(mapping_id_text, available=False, binding_control_revision=1)
    outcome = runner.run(stack.publish_overlay())
    assert outcome.status == "discarded"
    head = runner.run(stack.head())
    assert head is not None and head.head_epoch == OVERLAY_EPOCH


@then("an identical recomputed overlay digest does not advance the head")
def identical_overlay_unchanged(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    view = runner.run(stack.view_service.open_capability_view(_scope()))
    stack.facts.set(
        str(view.snapshot.mappings[0].mapping_id), available=False, binding_control_revision=2
    )
    outcome = runner.run(stack.publish_overlay())
    assert outcome.status == "unchanged"
    head = runner.run(stack.head())
    assert head is not None and head.head_epoch == OVERLAY_EPOCH


@given("caller A and caller B have views in the same workspace id")
def two_callers(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    caller_a = runner.stack(mcp_postgres, _scope("caller-a"))
    caller_b = runner.stack(mcp_postgres, _scope("caller-b"))

    async def seed() -> None:
        await caller_a.seed_workspace([binding()])
        await caller_a.seed_key("key-1")

    runner.run(seed())
    caller_a.discovery = FakeDiscovery((discovered(),))
    runner.run(caller_a.refresh())
    capability_state["caller_a"], capability_state["caller_b"] = caller_a, caller_b


@when("caller A reads caller B's head, snapshot, overlay or cursor")
def cross_caller_read(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    caller_b: CapabilityStack = capability_state["caller_b"]
    scope_b = _scope("caller-b")
    capability_state["cross_head"] = runner.run(caller_b.views.load_head(scope_b))
    capability_state["cross_snapshot"] = runner.run(caller_b.views.load_snapshot(scope_b, 1))
    capability_state["cross_overlay"] = runner.run(caller_b.views.load_overlay(scope_b, 1, 1))
    validator = CursorValidator(registry=TrustEpochRegistry())
    with pytest.raises(SigningKeyUnusable):
        validator.validate({"key_id": "key-1", "key_revision": 1, "state": "ACTIVE"})


@then("the result is indistinguishable from an absent view")
def indistinguishable(capability_state: dict[str, Any]) -> None:
    assert capability_state["cross_head"] is None
    assert capability_state["cross_snapshot"] is None
    assert capability_state["cross_overlay"] is None


@when("an overlay-only change advances the head")
def overlay_only_change(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    view = runner.run(stack.view_service.open_capability_view(_scope()))
    stack.facts.set(
        str(view.snapshot.mappings[0].mapping_id), available=False, binding_control_revision=2
    )
    runner.run(stack.publish_overlay())


@when("the caller refreshes with the current snapshot revision and a stale overlay revision")
def refresh_with_stale_overlay(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    head = runner.run(capability_state["stack"].head())
    assert head is not None
    capability_state["refresh_outcome"] = runner.run(
        capability_state["stack"].refresh(
            expected=ExpectedBase(head.head_epoch, head.snapshot_revision, 0)
        )
    )


@then("the refresh publishes a new snapshot on the latest overlay")
def refresh_uses_latest_overlay(capability_state: dict[str, Any]) -> None:
    outcome = capability_state["refresh_outcome"]
    assert outcome.status == "published"
    assert outcome.head.snapshot_revision == SECOND_REVISION
    assert outcome.head.overlay_revision == THIRD_REVISION


@when("the event relay claims and marks the first publication event")
def relay_claims_and_marks(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    relay = CapabilityViewEventRelay(mcp_postgres.app_factory)
    publication = runner.run(relay.claim(_scope(), owner="relay-a", lease_seconds=30))
    assert publication is not None
    capability_state["publication"] = publication
    runner.run(relay.mark_published(publication))


@then("the publication event is published and replayed in order")
def publication_event_published_and_replayed(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    scope = _scope()
    publication = capability_state["publication"]
    head = runner.run(capability_state["stack"].head())
    assert head is not None
    assert (publication.owner, publication.epoch) == ("relay-a", 1)
    assert publication.event.aggregate_seq == 1
    assert publication.event.payload["head_epoch"] == head.head_epoch
    engine = runner.engine(mcp_postgres)

    async def published() -> Any:
        async with engine.connect() as connection:
            result = await connection.execute(
                text(
                    """
                    SELECT published_at FROM mcp.capability_view_events
                    WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                      AND aggregate_id = :aggregate_id AND aggregate_seq = 1
                    """
                ),
                {
                    "tenant_id": scope.tenant_id,
                    "caller_id": scope.caller_id,
                    "aggregate_id": scope.workspace_id,
                },
            )
            return result.scalar_one()

    assert runner.run(published()) is not None
    log = CapabilityViewEventLog(mcp_postgres.app_factory)
    events = runner.run(log.replay(scope, after_seq=0, limit=10))
    assert [event.aggregate_seq for event in events] == [1]
    assert events[0].event_id == publication.event.event_id
    assert events[0].payload["workspace_id"] == head.workspace_id
    assert events[0].payload["head_epoch"] == head.head_epoch


def _collect(applied: list[int]) -> Any:
    async def apply(_session: Any, event: StoredEvent) -> None:
        applied.append(event.aggregate_seq)

    return apply


@when("a second publication is refreshed and the consumer applies the events in order")
def consume_publication_events(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack: CapabilityStack = capability_state["stack"]
    runner.run(stack.refresh())
    log = CapabilityViewEventLog(mcp_postgres.app_factory)
    applied: list[int] = []

    async def consume() -> tuple[list[Any], tuple[StoredEvent, ...]]:
        events = await log.replay(_scope(), after_seq=0, limit=10)
        consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER_NAME)
        return list(await consumer.recover(_scope(), events, _collect(applied))), events

    results, events = runner.run(consume())
    capability_state["consumer_results"] = results
    capability_state["consumer_applied"] = applied
    capability_state["consumer_events"] = events


@then("the consumer applies both events once and persists cursor 2")
def consumer_applies_once_and_persists_cursor(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    results = capability_state["consumer_results"]
    assert [result.status for result in results] == [DeliveryStatus.APPLIED, DeliveryStatus.APPLIED]
    assert capability_state["consumer_applied"] == [1, CURSOR_SEQ]
    fresh = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER_NAME)
    assert runner.run(fresh.cursor_seq(_scope())) == CURSOR_SEQ


@then("a duplicate delivery does not reapply the event")
def duplicate_delivery_does_not_reapply(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    consumer = CapabilityViewEventConsumer(mcp_postgres.app_factory, CONSUMER_NAME)
    applied: list[int] = []
    duplicate = runner.run(
        consumer.deliver(_scope(), capability_state["consumer_events"][1], _collect(applied))
    )
    assert duplicate.status == DeliveryStatus.DUPLICATE
    assert duplicate.last_applied_seq == CURSOR_SEQ
    assert applied == []
    assert runner.run(consumer.cursor_seq(_scope())) == CURSOR_SEQ


@given("the same caller has views in two workspaces")
def same_caller_two_workspaces(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    first = runner.stack(mcp_postgres, _scope())
    second = runner.stack(mcp_postgres, SECOND_WORKSPACE)

    async def seed() -> None:
        await first.seed_workspace([binding()])
        await second.seed_workspace([binding()])
        await first.seed_key("key-1")

    runner.run(seed())
    second.private_keys.entries.update(first.private_keys.entries)
    first.discovery = FakeDiscovery((discovered(),))
    second.discovery = FakeDiscovery((discovered(),))
    runner.run(first.refresh())
    runner.run(second.refresh())
    capability_state["workspace_one"] = first
    capability_state["workspace_two"] = second


@when("the caller reads the other workspace's head and snapshot")
def cross_workspace_read(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    scope_one = capability_state["workspace_one"].scope
    scope_two = capability_state["workspace_two"].scope

    async def read() -> tuple[int, int, int, int]:
        counts: list[int] = []
        async with caller_transaction(mcp_postgres.app_factory, scope_two) as session:
            for table in ("capability_view_heads", "capability_snapshots"):
                for workspace_id in (scope_one.workspace_id, scope_two.workspace_id):
                    value = await session.scalar(
                        text(
                            f"SELECT count(*) FROM mcp.{table} WHERE tenant_id = :tenant_id "
                            "AND caller_id = :caller_id AND workspace_id = :workspace_id"
                        ),
                        {
                            "tenant_id": scope_two.tenant_id,
                            "caller_id": scope_two.caller_id,
                            "workspace_id": workspace_id,
                        },
                    )
                    counts.append(int(value))
        return counts[0], counts[1], counts[2], counts[3]

    capability_state["cross_workspace_counts"] = runner.run(read())


@then("the cross-workspace read is indistinguishable from an absent view")
def cross_workspace_indistinguishable(capability_state: dict[str, Any]) -> None:
    cross_head, own_head, cross_snapshot, own_snapshot = capability_state["cross_workspace_counts"]
    assert (cross_head, cross_snapshot) == (0, 0)
    assert (own_head, own_snapshot) == (1, 1)


@then("a cross-workspace write is rejected")
def cross_workspace_write_rejected(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    scope_one = capability_state["workspace_one"].scope
    scope_two = capability_state["workspace_two"].scope

    async def write() -> None:
        async with caller_transaction(mcp_postgres.app_factory, scope_one) as session:
            await session.execute(
                text(
                    "INSERT INTO mcp.workspace_view_configs (tenant_id, caller_id, workspace_id, "
                    "exposure_config_revision, alias_config_revision) VALUES "
                    "(:tenant_id, :caller_id, :workspace_id, 1, 1)"
                ),
                {
                    "tenant_id": scope_two.tenant_id,
                    "caller_id": scope_two.caller_id,
                    "workspace_id": scope_two.workspace_id,
                },
            )

    with pytest.raises(DBAPIError):
        runner.run(write())
