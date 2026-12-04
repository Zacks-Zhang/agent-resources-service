"""基础设施边界：行校验、CAS 失败、事件缺口与并发 cursor。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta
from typing import cast
from uuid import UUID

import pytest
from mcp.capability.capability_support import NOW, make_key
from mcp.capability.infrastructure_support import (
    SCOPE,
    accept_candidate,
    bindings,
    candidate,
    facts_factory,
    mappings,
)
from mcp.capability.runtime import caller_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.mcp.application.ports import (
    ExpectedBase,
    OverlayPublication,
    SnapshotPublication,
)
from ars.domains.mcp.domain.catalog import CapabilitySnapshot, MappingMigration
from ars.domains.mcp.domain.errors import (
    CapabilityViewChanged,
    ExpectedBaseMismatch,
    KeyEventGap,
    SigningKeyTransitionInvalid,
)
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.keys import KeyEvent, KeyState
from ars.domains.mcp.domain.overlay import (
    RouteAvailabilityEntry,
    RouteAvailabilityOverlay,
)
from ars.domains.mcp.domain.overlay_builder import overlay_digest
from ars.domains.mcp.infrastructure import (
    PostgresBindingConfigRepository,
    PostgresCapabilityViewRepository,
    PostgresSigningKeyRepository,
)
from ars.domains.mcp.infrastructure._session import (
    bool_value,
    datetime_value,
    int_value,
    optional_datetime,
    optional_text,
    plain_transaction,
    text_value,
    uuid_value,
)
from ars.domains.mcp.infrastructure._view_rows import (
    HeadAdvance,
    advance_head,
    check_expected,
    ensure_migration_base,
    has_lower_revision,
)
from ars.domains.mcp.infrastructure.key_events import advance_cursor, replay_events
from ars.domains.mcp.infrastructure.key_repository import _check_previous
from ars.domains.mcp.infrastructure.task_repository import _task


def test_session_row_helpers_reject_wrong_types() -> None:
    row = {"value": 1}
    assert optional_text({"value": "text"}, "value") == "text"
    with pytest.raises(TypeError):
        text_value(row, "value")
    with pytest.raises(TypeError):
        optional_text(row, "value")
    with pytest.raises(TypeError):
        int_value(row | {"value": True}, "value")
    with pytest.raises(TypeError):
        bool_value(row, "value")
    with pytest.raises(TypeError):
        datetime_value(row, "value")
    with pytest.raises(TypeError):
        optional_datetime(row, "value")
    with pytest.raises(TypeError):
        uuid_value(row, "value")


def test_check_expected_rejects_a_stale_head() -> None:
    head = ViewHead(
        workspace_id="ws-1",
        head_epoch=1,
        snapshot_revision=1,
        snapshot_digest="sha256:" + "a" * 64,
        overlay_revision=1,
        overlay_digest="sha256:" + "b" * 64,
        basis_digest="sha256:" + "c" * 64,
        updated_at=NOW,
        updated_by="tester",
    )
    with pytest.raises(ExpectedBaseMismatch):
        check_expected(head, ExpectedBase(2, 1, 1))


def _entry(identifier, revision: int) -> RouteAvailabilityEntry:
    return RouteAvailabilityEntry(
        mapping_id=UUID(identifier),
        available=True,
        reason=None,
        binding_control_revision=revision,
        trust_view_revision=revision,
        health_revision=revision,
        observed_at=NOW,
    )


def _overlay(entries) -> RouteAvailabilityOverlay:
    return RouteAvailabilityOverlay(
        workspace_id="ws-1",
        snapshot_revision=1,
        overlay_revision=1,
        overlay_digest=overlay_digest("ws-1", 1, tuple(entries)),
        basis_digest="sha256:" + "b" * 64,
        mapping_count=len(entries),
        entries=tuple(entries),
        created_at=NOW,
    )


def test_has_lower_revision_ignores_new_mappings() -> None:
    current = _overlay([_entry("00000000-0000-0000-0000-00000000000a", 2)])
    candidate = _overlay(
        [
            _entry("00000000-0000-0000-0000-00000000000a", 3),
            _entry("00000000-0000-0000-0000-00000000000b", 1),
        ]
    )
    assert has_lower_revision(candidate, current) is False
    assert has_lower_revision(current, None) is False


def test_ensure_migration_base_rejects_another_snapshot() -> None:
    migration = MappingMigration(
        from_mapping_id=UUID("00000000-0000-0000-0000-000000000001"),
        to_mapping_id=mappings()[0].mapping_id,
        reason="moved",
        approval_evidence="approval",
        effective_snapshot_revision=2,
    )
    with pytest.raises(ExpectedBaseMismatch):
        ensure_migration_base(candidate(migrations=(migration,)), 1)


@pytest.mark.asyncio
async def test_advance_head_detects_stale_epoch(clean_mcp, mcp_postgres) -> None:
    binding_repository = PostgresBindingConfigRepository(mcp_postgres.app_factory)
    await binding_repository.replace_bindings(SCOPE, bindings())
    repository = PostgresCapabilityViewRepository(mcp_postgres.app_factory)
    outcome = await repository.publish_snapshot(
        SCOPE,
        publication=_snapshot_publication(),
    )
    stale = replace(outcome.head, head_epoch=outcome.head.head_epoch + 5)
    async with caller_transaction(mcp_postgres.app_factory, SCOPE) as session:
        with pytest.raises(ExpectedBaseMismatch):
            await advance_head(
                session,
                SCOPE,
                HeadAdvance(
                    head=stale,
                    snapshot=_snapshot(outcome.head.snapshot_digest),
                    overlay=_overlay([_entry("00000000-0000-0000-0000-00000000000a", 1)]),
                    actor="tester",
                    updated_at=NOW,
                ),
            )


def _snapshot_publication():
    return SnapshotPublication(
        candidate=candidate(),
        expected=ExpectedBase(0, 0, 0),
        actor="tester",
        facts_factory=facts_factory(),
        candidate_validator=accept_candidate,
    )


def _snapshot(digest: str):
    return CapabilitySnapshot(
        workspace_id="ws-1",
        snapshot_revision=1,
        schema_version="1.0.0",
        snapshot_digest=digest,
        alias_map_digest="sha256:" + "c" * 64,
        source_set_digest="sha256:" + "d" * 64,
        signing_key_id="key-1",
        signing_key_revision=1,
        view_signature="signature",
        created_at=NOW,
        mappings=mappings(),
    )


@pytest.mark.asyncio
async def test_replay_missing_key_returns_nothing(clean_mcp, mcp_postgres) -> None:
    async with plain_transaction(mcp_postgres.app_factory) as session:
        assert await replay_events(session, "missing", after_revision=0, limit=10) == ()


@pytest.mark.asyncio
async def test_replay_raises_when_events_are_missing(clean_mcp, mcp_postgres) -> None:
    repository = PostgresSigningKeyRepository(mcp_postgres.app_factory)
    await repository.append_key(make_key(), _event(1), previous=None)
    async with plain_transaction(mcp_postgres.app_factory) as session:
        await session.execute(text("DELETE FROM mcp.signing_key_events"))
    with pytest.raises(KeyEventGap):
        await repository.replay("key-1", after_revision=0, limit=10)


@pytest.mark.asyncio
async def test_replay_raises_when_it_stops_before_current_revision(clean_mcp, mcp_postgres) -> None:
    repository = PostgresSigningKeyRepository(mcp_postgres.app_factory)
    first = make_key()
    await repository.append_key(first, _event(1), previous=None)
    second = make_key()
    second = replace(second, key_revision=2, supersedes_revision=1)
    await repository.append_key(second, _event(2), previous=first)
    async with plain_transaction(mcp_postgres.app_factory) as session:
        await session.execute(
            text(
                """
                INSERT INTO mcp.signing_keys (
                    key_id, key_revision, public_key_jwk, state, not_before,
                    not_after, supersedes_revision, created_at
                ) VALUES ('key-1', 3, CAST(:jwk AS jsonb), 'ACTIVE', :not_before,
                          :not_after, 2, now())
                """
            ),
            {
                "jwk": '{"crv":"Ed25519","kty":"OKP","x":"YWJj"}',
                "not_before": NOW,
                "not_after": NOW + timedelta(days=1),
            },
        )
    with pytest.raises(KeyEventGap):
        await repository.replay("key-1", after_revision=0, limit=10)


def _event(revision: int):
    return KeyEvent(
        event_id=f"edge-{revision}",
        key_id="key-1",
        key_revision=revision,
        state=KeyState.ACTIVE,
        effective_at=NOW,
        revocation_id=None,
        reason="registered",
        evidence_ref="evidence",
    )


@pytest.mark.asyncio
async def test_advance_cursor_detects_concurrent_move() -> None:
    class _Result:
        rowcount = 0

    class _Session:
        async def execute(self, *args):
            return _Result()

    with pytest.raises(KeyEventGap):
        await advance_cursor(cast(AsyncSession, _Session()), cast(Mapping[str, object], {}))


def test_check_previous_rejects_missing_base() -> None:
    with pytest.raises(SigningKeyTransitionInvalid):
        _check_previous(None, make_key())


def test_task_row_must_be_a_mapping() -> None:
    with pytest.raises(TypeError):
        _task(object())


@pytest.mark.asyncio
async def test_publish_overlay_requires_an_existing_head(clean_mcp, mcp_postgres) -> None:
    repository = PostgresCapabilityViewRepository(mcp_postgres.app_factory)
    with pytest.raises(CapabilityViewChanged):
        await repository.publish_overlay(
            SCOPE,
            publication=OverlayPublication(
                snapshot_revision=1,
                expected=ExpectedBase(0, 0, 0),
                actor="tester",
                facts_factory=facts_factory(),
            ),
        )


@pytest.mark.asyncio
async def test_publish_overlay_rejects_another_snapshot(clean_mcp, mcp_postgres) -> None:
    binding_repository = PostgresBindingConfigRepository(mcp_postgres.app_factory)
    await binding_repository.replace_bindings(SCOPE, bindings())
    repository = PostgresCapabilityViewRepository(mcp_postgres.app_factory)
    await repository.publish_snapshot(SCOPE, publication=_snapshot_publication())
    with pytest.raises(CapabilityViewChanged):
        await repository.publish_overlay(
            SCOPE,
            publication=OverlayPublication(
                snapshot_revision=2,
                expected=ExpectedBase(1, 1, 1),
                actor="tester",
                facts_factory=facts_factory(),
            ),
        )
