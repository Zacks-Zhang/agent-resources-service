"""R-G01 返工回归：读取完整性、发布 outbox、锁内验签、overlay-only 刷新与迁移语义。"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from bdd_support import LoopRunner, binding, discovered
from mcp.capability.runtime import McpPostgres
from sqlalchemy import text

from ars.domains.mcp.application.candidate import CandidateRequest
from ars.domains.mcp.application.errors import CandidateInvalid, CapabilityViewUnavailable
from ars.domains.mcp.application.ports import (
    ExpectedBase,
    OverlayPublication,
    SnapshotPublication,
)
from ars.domains.mcp.application.publish import RefreshRequest
from ars.domains.mcp.domain.errors import (
    CapabilityViewChanged,
    ExpectedBaseMismatch,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.infrastructure import view_repository

SCOPE = CallerScope("tenant-1", "caller-a", "ws-1")
SECOND_REVISION = 2
THIRD_REVISION = 3


@pytest.fixture
def runner(clean_mcp: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


def _publish(runner: LoopRunner, postgres: McpPostgres) -> Any:
    stack = runner.stack(postgres, SCOPE)

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery.items = (discovered(),)
    runner.run(stack.refresh())
    return stack


def _execute(runner: LoopRunner, postgres: McpPostgres, statement: str) -> None:
    engine = runner.engine(postgres)

    async def run() -> None:
        async with engine.begin() as connection:
            await connection.execute(text(statement))

    runner.run(run())


def test_read_path_rejects_tampered_mapping_rows(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    _execute(
        runner,
        mcp_postgres,
        "UPDATE mcp.capability_mappings SET descriptor_digest = 'sha256:' || repeat('a', 64)",
    )
    with pytest.raises(CapabilityViewUnavailable):
        runner.run(stack.view_service.open_capability_view(SCOPE))


def test_read_path_rejects_deleted_alias_rows(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    _execute(runner, mcp_postgres, "DELETE FROM mcp.alias_map_entries")
    with pytest.raises(CapabilityViewUnavailable):
        runner.run(stack.view_service.open_capability_view(SCOPE))


def test_read_path_rejects_tampered_overlay_rows(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    _execute(
        runner,
        mcp_postgres,
        "UPDATE mcp.route_availability_entries SET health_revision = health_revision + 1",
    )
    with pytest.raises(CapabilityViewUnavailable):
        runner.run(stack.view_service.open_capability_view(SCOPE))


def test_read_path_rejects_replaced_snapshot_digest(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    _execute(
        runner,
        mcp_postgres,
        "UPDATE mcp.capability_snapshots SET snapshot_digest = 'sha256:' || repeat('b', 64)",
    )
    with pytest.raises(CapabilityViewUnavailable):
        runner.run(stack.view_service.open_capability_view(SCOPE))


def test_read_path_rejects_head_overlay_digest_drift(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    _execute(
        runner,
        mcp_postgres,
        "UPDATE mcp.capability_view_heads SET overlay_digest = 'sha256:' || repeat('d', 64)",
    )
    with pytest.raises(CapabilityViewUnavailable):
        runner.run(stack.view_service.open_capability_view(SCOPE))


def test_overlay_publish_without_head_rejects_nonzero_base(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = runner.stack(mcp_postgres, SCOPE)

    async def facts(_: int) -> dict[str, Any]:
        return {}

    publication = OverlayPublication(
        snapshot_revision=1,
        expected=ExpectedBase(0, 1, 0),
        actor="tester",
        facts_factory=facts,
    )
    with pytest.raises(CapabilityViewChanged):
        runner.run(stack.views.publish_overlay(SCOPE, publication=publication))


def test_overlay_publish_rejects_stale_expected_base(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)

    async def facts(_: int) -> dict[str, Any]:
        return {}

    publication = OverlayPublication(
        snapshot_revision=1,
        expected=ExpectedBase(9, 1, 1),
        actor="tester",
        facts_factory=facts,
    )
    with pytest.raises(ExpectedBaseMismatch):
        runner.run(stack.views.publish_overlay(SCOPE, publication=publication))


def test_publication_writes_an_outbox_event_in_the_same_transaction(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    _publish(runner, mcp_postgres)
    engine = runner.engine(mcp_postgres)

    async def read() -> tuple[int, str, int]:
        async with engine.connect() as connection:
            row = (
                await connection.execute(
                    text(
                        "SELECT aggregate_seq, event_type, "
                        "(payload_json->>'head_epoch')::int FROM mcp.capability_view_events"
                    )
                )
            ).one()
            return int(row[0]), str(row[1]), int(row[2])

    assert runner.run(read()) == (1, "mcp.capability_view.published", 1)


def test_outbox_rollback_leaves_no_event(
    runner: LoopRunner, mcp_postgres: McpPostgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    stack = _publish(runner, mcp_postgres)
    original = view_repository.insert_publication_event

    async def exploding(session: Any, scope: CallerScope, head: Any, actor: str) -> None:
        await original(session, scope, head, actor)
        raise RuntimeError("boom after outbox insert")

    monkeypatch.setattr(view_repository, "insert_publication_event", exploding)
    stack.discovery.items = (discovered(locator="tool://beta"),)
    with pytest.raises(RuntimeError, match="boom"):
        runner.run(stack.refresh())
    engine = runner.engine(mcp_postgres)

    async def count() -> int:
        async with engine.connect() as connection:
            value = await connection.execute(
                text("SELECT count(*) FROM mcp.capability_view_events")
            )
            return int(value.scalar_one())

    assert runner.run(count()) == 1


def test_forged_candidate_is_rejected_inside_the_lock(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    config = runner.run(stack.config.current_config(SCOPE))
    candidate = runner.run(
        stack.publisher._builder.build(
            CandidateRequest(
                workspace_id="ws-1",
                bindings=(binding(),),
                discovered=(discovered(),),
                config=config,
                migration_approval_evidence=None,
                previous=None,
            )
        )
    )
    forged = replace(
        candidate,
        view_signature="forged",
        snapshot_digest="sha256:" + "c" * 64,
    )

    async def facts(_: int) -> dict[str, Any]:
        return {}

    publication = SnapshotPublication(
        candidate=forged,
        expected=ExpectedBase(0, 1, 0),
        actor="tester",
        facts_factory=facts,
        candidate_validator=stack.publisher._builder.validate_candidate,
    )
    with pytest.raises((CandidateInvalid, SigningKeyUnusable)):
        runner.run(stack.views.publish_snapshot(SCOPE, publication=publication))
    head = runner.run(stack.head())
    assert head is not None and head.head_epoch == 1


def test_revoked_key_rejects_a_prebuilt_candidate(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    config = runner.run(stack.config.current_config(SCOPE))
    candidate = runner.run(
        stack.publisher._builder.build(
            CandidateRequest(
                workspace_id="ws-1",
                bindings=(binding(),),
                discovered=(discovered(),),
                config=config,
                migration_approval_evidence=None,
                previous=None,
            )
        )
    )
    runner.run(
        stack.key_service.revoke(
            "key-1", reason="compromised", evidence_ref="test:revoke", revocation_id="rev-1"
        )
    )

    async def facts(_: int) -> dict[str, Any]:
        return {}

    publication = SnapshotPublication(
        candidate=candidate,
        expected=ExpectedBase(0, 1, 0),
        actor="tester",
        facts_factory=facts,
        candidate_validator=stack.publisher._builder.validate_candidate,
    )
    with pytest.raises(SigningKeyUnusable):
        runner.run(stack.views.publish_snapshot(SCOPE, publication=publication))
    head = runner.run(stack.head())
    assert head is not None and head.head_epoch == 1


def test_overlay_only_advance_does_not_block_refresh(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    view = runner.run(stack.view_service.open_capability_view(SCOPE))
    stack.facts.set(
        str(view.snapshot.mappings[0].mapping_id), available=False, binding_control_revision=2
    )
    runner.run(stack.publish_overlay())
    head = runner.run(stack.head())
    assert head is not None and head.overlay_revision == SECOND_REVISION

    outcome = runner.run(stack.refresh(expected=ExpectedBase(0, 1, 1)))

    assert outcome.status == "published"
    assert outcome.head.snapshot_revision == SECOND_REVISION
    assert outcome.head.overlay_revision == THIRD_REVISION


def test_newer_snapshot_still_rejects_refresh(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    stack.discovery.items = (discovered(locator="tool://beta"),)
    runner.run(stack.refresh())
    with pytest.raises(ExpectedBaseMismatch):
        runner.run(stack.refresh(expected=ExpectedBase(0, 1, 1)))


def test_new_capability_records_no_migration(runner: LoopRunner, mcp_postgres: McpPostgres) -> None:
    stack = _publish(runner, mcp_postgres)
    stack.discovery.items = (discovered(), discovered(locator="tool://beta"))
    runner.run(stack.refresh())
    head = runner.run(stack.head())
    assert head is not None
    stored = runner.run(stack.views.load_snapshot(SCOPE, head.snapshot_revision))
    assert stored is not None and stored.migrations == ()


def test_multi_capability_locator_change_records_each_migration(
    runner: LoopRunner, mcp_postgres: McpPostgres
) -> None:
    stack = _publish(runner, mcp_postgres)
    stack.discovery.items = (discovered(locator="tool://alpha"), discovered(locator="tool://beta"))
    runner.run(stack.refresh())
    head = runner.run(stack.head())
    assert head is not None
    runner.run(
        stack.publisher.refresh(
            SCOPE,
            request=RefreshRequest(
                expected=ExpectedBase(
                    head.head_epoch, head.snapshot_revision, head.overlay_revision
                ),
                discovered=(
                    discovered(locator="tool://gamma"),
                    discovered(locator="tool://delta"),
                ),
                actor="tester",
                migration_approval_evidence=None,
            ),
        )
    )
    head = runner.run(stack.head())
    assert head is not None
    stored = runner.run(stack.views.load_snapshot(SCOPE, head.snapshot_revision))
    assert stored is not None and len(stored.migrations) == SECOND_REVISION
    assert all(item.approval_evidence is None for item in stored.migrations)
