from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest
import pytest_asyncio
from contract.plugin_trust.test_trust_evaluation import _anchor, _policy
from integration.plugin_trust.runtime import (
    DATABASE,
    LOCAL_PASSWORD,
    FakeSigner,
    FakeVerifier,
    caller_transaction,
    plugin_trust_postgres,
)
from integration.plugin_trust.test_trust_registry import _artifact, _revocation, _seed
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    MutationMetadata,
    TrustContractError,
    TrustDecisionService,
    TrustLevel,
    TrustRegistry,
    TrustScope,
)

__all__ = ["plugin_trust_postgres"]

AT = datetime(2026, 11, 30, tzinfo=UTC)
DIGEST = "sha256:" + "a" * 64
FK_NAMES = {
    "audit_source_event_fk",
    "consumer_conflict_cursor_fk",
    "consumer_conflict_event_fk",
    "consumer_cursor_scope_fk",
    "consumer_gap_cursor_fk",
    "consumer_gap_event_fk",
    "consumer_inbox_cursor_fk",
    "consumer_inbox_event_fk",
    "outbox_source_event_fk",
    "revocation_entry_membership_fk",
    "revocation_index_revocation_fk",
    "revocation_index_view_fk",
    "revocation_membership_set_fk",
    "views_revision_fk",
}


class CountingSigner(FakeSigner):
    def __init__(self) -> None:
        self.calls = 0

    def sign_view(self, payload: dict[str, Any]) -> str:
        self.calls += 1
        return super().sign_view(payload)


@pytest_asyncio.fixture(autouse=True)
async def clean_relation_db(plugin_trust_postgres):
    engine = create_async_engine(
        f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/{DATABASE}",
        poolclass=NullPool,
    )
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    """
                    TRUNCATE
                      plugin_trust.consumer_conflicts, plugin_trust.consumer_gaps,
                      plugin_trust.consumer_inbox, plugin_trust.consumer_cursors,
                      plugin_trust.revocation_index_entries,
                      plugin_trust.revocation_set_memberships,
                      plugin_trust.revocation_indexes, plugin_trust.revocation_sets,
                      plugin_trust.view_revisions, plugin_trust.views,
                      plugin_trust.outbox, plugin_trust.audit_records,
                      plugin_trust.events, plugin_trust.revocations,
                      plugin_trust.anchor_identities, plugin_trust.anchors,
                      plugin_trust.policies, plugin_trust.request_receipts,
                      plugin_trust.scope_heads
                    RESTART IDENTITY CASCADE
                    """
                )
            )
            await connection.execute(
                text("UPDATE plugin_trust.registry_heads SET view_revision = 0 WHERE singleton")
            )
        yield
    finally:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    """
                    TRUNCATE
                      plugin_trust.consumer_conflicts, plugin_trust.consumer_gaps,
                      plugin_trust.consumer_inbox, plugin_trust.consumer_cursors,
                      plugin_trust.revocation_index_entries,
                      plugin_trust.revocation_set_memberships,
                      plugin_trust.revocation_indexes, plugin_trust.revocation_sets,
                      plugin_trust.view_revisions, plugin_trust.views,
                      plugin_trust.outbox, plugin_trust.audit_records,
                      plugin_trust.events, plugin_trust.revocations,
                      plugin_trust.anchor_identities, plugin_trust.anchors,
                      plugin_trust.policies, plugin_trust.request_receipts,
                      plugin_trust.scope_heads
                    RESTART IDENTITY CASCADE
                    """
                )
            )
            await connection.execute(
                text("UPDATE plugin_trust.registry_heads SET view_revision = 0 WHERE singleton")
            )
        await engine.dispose()


def _tenant_policy(scope_id: str, sequence: int) -> dict[str, Any]:
    return {
        **_policy("SYSTEM", "SYSTEM"),
        "policy_id": f"policy-{scope_id}",
        "scope_type": "TENANT",
        "scope_id": scope_id,
        "trust_seq": sequence,
        "signer_anchor_id": "key-a",
        "allowed_anchor_ids": ["key-a"],
    }


@pytest.mark.asyncio
async def test_same_request_id_is_isolated_by_owner_tenant(plugin_trust_postgres) -> None:
    request_id = "shared-caller-request"
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        sequence = await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))
        await registry.register_policy(
            {
                **_policy("SYSTEM", "SYSTEM"),
                "policy_version": 2,
                "supersedes_revision": 1,
                "trust_seq": sequence,
                "signer_anchor_id": "root",
                "allowed_anchor_ids": ["key-a"],
            },
            MutationMetadata(request_id, "admin-system", AT),
        )

    for tenant_id in ("tenant-a", "tenant-b"):
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, "*"
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            sequence = await registry.next_trust_seq(
                TrustScope("TENANT", tenant_id), tenant_id=tenant_id
            )
            await registry.register_policy(
                _tenant_policy(tenant_id, sequence),
                MutationMetadata(request_id, f"admin-{tenant_id}", AT, tenant_id),
            )

    for tenant_id, caller_id in (
        ("SYSTEM", "SYSTEM"),
        ("tenant-a", "*"),
        ("tenant-b", "*"),
    ):
        async with caller_transaction(
            plugin_trust_postgres.app_factory, tenant_id, caller_id
        ) as session:
            receipts = (
                await session.execute(
                    text(
                        "SELECT owner_tenant_id FROM plugin_trust.request_receipts "
                        "WHERE request_id = :request_id AND owner_tenant_id = :owner"
                    ),
                    {"request_id": request_id, "owner": tenant_id},
                )
            ).all()
            assert [tuple(row) for row in receipts] == [(tenant_id,)]


@pytest.mark.asyncio
async def test_anchor_and_revocation_ids_are_owner_and_scope_qualified(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).register_anchor(
            _anchor("root", "sha256:" + "0" * 64, parent=None),
            MutationMetadata("identity-root", "admin-system", AT),
        )

    scopes = (
        ("tenant-a", "caller-a", "a"),
        ("tenant-a", "caller-b", "b"),
        ("tenant-b", "caller-b", "c"),
    )
    for tenant_id, caller_id, fill in scopes:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            scope = TrustScope("CALLER", caller_id)
            await registry.register_anchor(
                _anchor(
                    "shared-anchor",
                    "sha256:" + fill * 64,
                    parent="root",
                    scope_type="CALLER",
                    scope_id=caller_id,
                ),
                MutationMetadata(
                    f"identity-anchor-{tenant_id}-{caller_id}",
                    "admin-1",
                    AT,
                    tenant_id,
                ),
            )
            sequence = await registry.next_trust_seq(scope, tenant_id=tenant_id)
            revocation = _revocation(sequence)
            revocation.update(
                revocation_id="shared-revocation",
                scope_type="CALLER",
                scope_id=caller_id,
                trust_seq=sequence,
                request_id=f"identity-revocation-{tenant_id}-{caller_id}",
            )
            await registry.revoke(revocation, tenant_id=tenant_id)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("conflict_scope_type", "conflict_scope_id", "conflict_tenant_id"),
    [
        ("SYSTEM", "SYSTEM", None),
        ("TENANT", "tenant-a", "tenant-a"),
    ],
)
@pytest.mark.parametrize("conflict_state", ["ACTIVE", "EXPIRED"])
async def test_ambiguous_visible_anchor_ids_fail_before_signing(
    plugin_trust_postgres,
    conflict_scope_type: str,
    conflict_scope_id: str,
    conflict_tenant_id: str | None,
    conflict_state: str,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).register_anchor(
            _anchor(
                "shared-anchor",
                "sha256:" + "d" * 64,
                parent="root",
                scope_type="CALLER",
                scope_id="caller-a",
            ),
            MutationMetadata("ambiguous-caller-anchor", "admin-1", AT, "tenant-a"),
        )

    context_tenant_id = conflict_tenant_id or "SYSTEM"
    context_caller_id = "*" if conflict_scope_type == "TENANT" else "SYSTEM"
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, context_tenant_id, context_caller_id
    ) as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).register_anchor(
            _anchor(
                "shared-anchor",
                "sha256:" + "e" * 64,
                parent="root",
                state=conflict_state,
                scope_type=conflict_scope_type,
                scope_id=conflict_scope_id,
            ),
            MutationMetadata("ambiguous-conflict-anchor", "admin-1", AT, conflict_tenant_id),
        )

    signer = CountingSigner()
    context = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        with pytest.raises(TrustContractError, match="plugin-trust-anchor"):
            await TrustRegistry(session, signer, FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    assert signer.calls == 0


@pytest.mark.asyncio
async def test_revocation_index_storage_is_shared_by_caller_and_revision(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await _seed(registry)
        for index in range(3):
            sequence = await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))
            revocation = _revocation(sequence)
            revocation.update(
                revocation_id=f"shared-set-revocation-{index}",
                subject_id=f"plugin-{index}",
                plugin_id=f"plugin-{index}",
                artifact_digest="sha256:" + str(index) * 64,
                request_id=f"shared-set-request-{index}",
            )
            await registry.revoke(revocation)

    contexts = (
        EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        EvaluationContext("tenant-a", "caller-b", TrustLevel.REVIEWED_TRUSTED, AT),
    )
    for context in contexts:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, context.tenant_id, context.caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).register_anchor(
            _anchor("root", "sha256:" + "0" * 64, parent=None),
            MutationMetadata("shared-set-revision-bump", "admin-system", AT),
        )

    for context in contexts:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, context.tenant_id, context.caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    engine = create_async_engine(
        f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/{DATABASE}",
        poolclass=NullPool,
    )
    try:
        async with engine.connect() as connection:
            counts = (
                await connection.execute(
                    text(
                        """
                        WITH caller_views AS (
                          SELECT * FROM plugin_trust.views
                          WHERE context_scope_type = 'CALLER'
                        ), caller_indices AS (
                          SELECT DISTINCT index.*
                          FROM plugin_trust.revocation_indexes index
                          JOIN caller_views view
                            ON view.revocation_index_digest = index.index_digest
                        ), caller_sets AS (
                          SELECT DISTINCT set_digest FROM caller_indices
                        )
                        SELECT
                          (SELECT count(*) FROM caller_sets),
                          (SELECT count(*) FROM caller_indices),
                          (SELECT count(*) FROM plugin_trust.revocation_index_entries entry
                           JOIN caller_sets set ON set.set_digest = entry.set_digest
                           WHERE entry.owner_tenant_id = 'tenant-a'),
                          (SELECT count(*) FROM caller_views),
                          (SELECT count(DISTINCT revocation_index_digest) FROM caller_views)
                        """
                    )
                )
            ).one()
            lookup_indexes = (
                (
                    await connection.execute(
                        text(
                            """
                        SELECT indexname
                        FROM pg_catalog.pg_indexes
                        WHERE schemaname = 'plugin_trust'
                          AND indexname IN (
                            'views_context_lookup',
                            'views_revocation_index_lookup',
                            'revocation_index_set_lookup',
                            'revocation_membership_set_lookup'
                          )
                        ORDER BY indexname
                        """
                        )
                    )
                )
                .scalars()
                .all()
            )
    finally:
        await engine.dispose()

    assert tuple(counts) == (1, 2, 3, 4, 2)
    assert lookup_indexes == [
        "revocation_index_set_lookup",
        "revocation_membership_set_lookup",
        "views_context_lookup",
        "views_revocation_index_lookup",
    ]


@pytest.mark.asyncio
async def test_revocation_index_ref_supports_distinct_caller_contents(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    for caller_id, fill in (("caller-a", "7"), ("caller-b", "8")):
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "tenant-a", caller_id
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            sequence = await registry.next_trust_seq(
                TrustScope("CALLER", caller_id), tenant_id="tenant-a"
            )
            revocation = _revocation(sequence)
            revocation.update(
                revocation_id=f"caller-only-{caller_id}",
                scope_type="CALLER",
                scope_id=caller_id,
                trust_seq=sequence,
                subject_id=f"plugin-{caller_id}",
                plugin_id=f"plugin-{caller_id}",
                artifact_digest="sha256:" + fill * 64,
                request_id=f"caller-only-request-{caller_id}",
            )
            await registry.revoke(revocation, tenant_id="tenant-a")

    for caller_id in ("caller-a", "caller-b"):
        context = EvaluationContext("tenant-a", caller_id, TrustLevel.REVIEWED_TRUSTED, AT)
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "tenant-a", caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    engine = create_async_engine(
        f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/{DATABASE}",
        poolclass=NullPool,
    )
    try:
        async with engine.connect() as connection:
            rows = (
                await connection.execute(
                    text(
                        """
                        WITH latest_views AS (
                          SELECT *,
                            row_number() OVER (
                              PARTITION BY context_scope_type, context_scope_id,
                                           owner_tenant_id
                              ORDER BY view_revision DESC
                            ) AS rank
                          FROM plugin_trust.views
                          WHERE context_scope_type = 'CALLER'
                            AND context_scope_id IN ('caller-a', 'caller-b')
                        )
                        SELECT view.context_scope_id, index.index_ref,
                               index.index_digest, index.view_revision
                        FROM latest_views view
                        JOIN plugin_trust.revocation_indexes index
                          ON index.index_digest = view.revocation_index_digest
                        WHERE view.rank = 1
                        ORDER BY view.context_scope_id
                        """
                    )
                )
            ).all()
    finally:
        await engine.dispose()

    assert tuple(row[0] for row in rows) == ("caller-a", "caller-b")
    assert rows[0][1] == rows[1][1]
    assert rows[0][2] != rows[1][2]
    assert rows[0][3] == rows[1][3]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tenant_order",
    [("tenant-a", "tenant-b"), ("tenant-b", "tenant-a")],
)
async def test_identical_revocation_sets_share_content_without_cross_tenant_entries(
    plugin_trust_postgres, tenant_order: tuple[str, str]
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    caller_id = "shared-caller"
    for tenant_id in tenant_order:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            sequence = await registry.next_trust_seq(
                TrustScope("CALLER", caller_id), tenant_id=tenant_id
            )
            revocation = _revocation(sequence)
            revocation.update(
                revocation_id="shared-revocation",
                scope_type="CALLER",
                scope_id=caller_id,
                trust_seq=sequence,
                request_id="shared-cross-tenant-request",
            )
            await registry.revoke(revocation, tenant_id=tenant_id)

    for tenant_id in ("tenant-a", "tenant-b"):
        context = EvaluationContext(tenant_id, caller_id, TrustLevel.REVIEWED_TRUSTED, AT)
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    engine = create_async_engine(
        f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/{DATABASE}",
        poolclass=NullPool,
    )
    try:
        async with engine.connect() as connection:
            memberships = (
                await connection.execute(
                    text(
                        "SELECT owner_tenant_id, set_digest "
                        "FROM plugin_trust.revocation_set_memberships "
                        "WHERE owner_tenant_id IN ('tenant-a', 'tenant-b') "
                        "ORDER BY owner_tenant_id"
                    )
                )
            ).all()
            entries = (
                await connection.execute(
                    text(
                        "SELECT owner_tenant_id, set_digest, fact_owner_tenant_id "
                        "FROM plugin_trust.revocation_index_entries "
                        "WHERE owner_tenant_id IN ('tenant-a', 'tenant-b') "
                        "ORDER BY owner_tenant_id"
                    )
                )
            ).all()
            views = (
                await connection.execute(
                    text(
                        """
                        WITH latest_views AS (
                          SELECT *, row_number() OVER (
                            PARTITION BY owner_tenant_id, context_scope_type,
                                         context_scope_id
                            ORDER BY view_revision DESC
                          ) AS rank
                          FROM plugin_trust.views
                          WHERE context_scope_type = 'CALLER'
                            AND owner_tenant_id IN ('tenant-a', 'tenant-b')
                        )
                        SELECT owner_tenant_id, revocation_index_digest
                        FROM latest_views WHERE rank = 1
                        ORDER BY owner_tenant_id
                        """
                    )
                )
            ).all()
    finally:
        await engine.dispose()

    assert tuple(row[0] for row in memberships) == ("tenant-a", "tenant-b")
    assert memberships[0][1] == memberships[1][1]
    assert tuple(row[0] for row in entries) == ("tenant-a", "tenant-b")
    assert all(row[0] == row[2] for row in entries)
    assert entries[0][1] == entries[1][1] == memberships[0][1]
    assert views[0][1] == views[1][1]

    for tenant_id in ("tenant-a", "tenant-b"):
        async with caller_transaction(
            plugin_trust_postgres.app_factory, tenant_id, caller_id
        ) as session:
            app_entries = (
                await session.execute(
                    text(
                        "SELECT owner_tenant_id, fact_owner_tenant_id "
                        "FROM plugin_trust.revocation_index_entries"
                    )
                )
            ).all()
            app_memberships = (
                await session.execute(
                    text(
                        "SELECT owner_tenant_id, set_digest "
                        "FROM plugin_trust.revocation_set_memberships"
                    )
                )
            ).all()
        assert [tuple(row) for row in app_entries] == [(tenant_id, tenant_id)]
        assert [tuple(row) for row in app_memberships] == [(tenant_id, memberships[0][1])]

        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            admin_entries = (
                await session.execute(
                    text(
                        "SELECT owner_tenant_id, fact_owner_tenant_id "
                        "FROM plugin_trust.revocation_index_entries"
                    )
                )
            ).all()
            admin_memberships = (
                await session.execute(
                    text(
                        "SELECT owner_tenant_id, set_digest "
                        "FROM plugin_trust.revocation_set_memberships"
                    )
                )
            ).all()
        assert [tuple(row) for row in admin_entries] == [(tenant_id, tenant_id)]
        assert [tuple(row) for row in admin_memberships] == [(tenant_id, memberships[0][1])]

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-b", caller_id
    ) as session:
        with pytest.raises(DBAPIError, match="row-level security"):
            async with session.begin_nested():
                await session.execute(
                    text(
                        "INSERT INTO plugin_trust.revocation_set_memberships "
                        "(owner_tenant_id, set_digest, created_at) "
                        "VALUES ('tenant-a', :set_digest, :created_at)"
                    ),
                    {"set_digest": memberships[0][1], "created_at": AT},
                )

    for tenant_id in ("tenant-a", "tenant-b"):
        context = EvaluationContext(tenant_id, caller_id, TrustLevel.REVIEWED_TRUSTED, AT)
        async with caller_transaction(
            plugin_trust_postgres.app_factory, tenant_id, caller_id
        ) as session:
            decision = await TrustDecisionService(session, FakeVerifier()).evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )
        assert decision.code is DecisionCode.ARTIFACT_REVOKED


@pytest.mark.asyncio
async def test_identical_cross_tenant_revocation_sets_are_concurrency_safe(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    caller_id = "shared-caller"

    async def revoke(tenant_id: str) -> None:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            revocation = _revocation(1)
            revocation.update(
                revocation_id="concurrent-shared-revocation",
                scope_type="CALLER",
                scope_id=caller_id,
                trust_seq=1,
                request_id="concurrent-shared-request",
            )
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).revoke(
                revocation, tenant_id=tenant_id
            )

    await asyncio.gather(revoke("tenant-a"), revoke("tenant-b"))

    async def publish(tenant_id: str) -> None:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                EvaluationContext(tenant_id, caller_id, TrustLevel.REVIEWED_TRUSTED, AT)
            )

    await asyncio.gather(publish("tenant-a"), publish("tenant-b"))

    engine = create_async_engine(
        f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/{DATABASE}",
        poolclass=NullPool,
    )
    try:
        async with engine.connect() as connection:
            memberships = (
                await connection.execute(
                    text(
                        "SELECT owner_tenant_id, set_digest "
                        "FROM plugin_trust.revocation_set_memberships "
                        "WHERE owner_tenant_id IN ('tenant-a', 'tenant-b') "
                        "ORDER BY owner_tenant_id"
                    )
                )
            ).all()
            entries = (
                await connection.execute(
                    text(
                        "SELECT owner_tenant_id, fact_owner_tenant_id "
                        "FROM plugin_trust.revocation_index_entries "
                        "WHERE owner_tenant_id IN ('tenant-a', 'tenant-b') "
                        "ORDER BY owner_tenant_id"
                    )
                )
            ).all()
            views = (
                await connection.execute(
                    text(
                        """
                        WITH latest_views AS (
                          SELECT *, row_number() OVER (
                            PARTITION BY owner_tenant_id, context_scope_type,
                                         context_scope_id
                            ORDER BY view_revision DESC
                          ) AS rank
                          FROM plugin_trust.views
                          WHERE context_scope_type = 'CALLER'
                            AND owner_tenant_id IN ('tenant-a', 'tenant-b')
                        )
                        SELECT owner_tenant_id, revocation_index_digest
                        FROM latest_views WHERE rank = 1
                        ORDER BY owner_tenant_id
                        """
                    )
                )
            ).all()
    finally:
        await engine.dispose()

    assert [tuple(row[:2]) for row in memberships] == [
        ("tenant-a", memberships[0][1]),
        ("tenant-b", memberships[0][1]),
    ]
    assert [tuple(row) for row in entries] == [
        ("tenant-a", "tenant-a"),
        ("tenant-b", "tenant-b"),
    ]
    assert views[0][1] == views[1][1]


@pytest.mark.asyncio
async def test_partially_overlapping_revocation_sets_remain_owner_scoped(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    caller_id = "shared-caller"
    for tenant_id, unique_id in (("tenant-a", "tenant-a-only"), ("tenant-b", "tenant-b-only")):
        for revocation_id in ("shared-common", unique_id):
            async with caller_transaction(
                plugin_trust_postgres.admin_factory, tenant_id, caller_id
            ) as session:
                registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
                sequence = await registry.next_trust_seq(
                    TrustScope("CALLER", caller_id), tenant_id=tenant_id
                )
                revocation = _revocation(sequence)
                revocation.update(
                    revocation_id=revocation_id,
                    scope_type="CALLER",
                    scope_id=caller_id,
                    trust_seq=sequence,
                    request_id=f"{tenant_id}-{revocation_id}",
                )
                await registry.revoke(revocation, tenant_id=tenant_id)

    for tenant_id in ("tenant-a", "tenant-b"):
        context = EvaluationContext(tenant_id, caller_id, TrustLevel.REVIEWED_TRUSTED, AT)
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, tenant_id, caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    for tenant_id in ("tenant-a", "tenant-b"):
        async with caller_transaction(
            plugin_trust_postgres.app_factory, tenant_id, caller_id
        ) as session:
            rows = (
                await session.execute(
                    text(
                        """
                        WITH latest_views AS (
                          SELECT *, row_number() OVER (
                            PARTITION BY owner_tenant_id, context_scope_type,
                                         context_scope_id
                            ORDER BY view_revision DESC
                          ) AS rank
                          FROM plugin_trust.views
                          WHERE context_scope_type = 'CALLER'
                            AND owner_tenant_id = :tenant_id
                            AND context_scope_id = :caller_id
                        ), latest_set AS (
                          SELECT index.set_digest
                          FROM latest_views view
                          JOIN plugin_trust.revocation_indexes index
                            ON index.index_digest = view.revocation_index_digest
                          WHERE view.rank = 1
                        )
                        SELECT owner_tenant_id, fact_owner_tenant_id, revocation_id
                        FROM plugin_trust.revocation_index_entries
                        WHERE owner_tenant_id = :tenant_id
                          AND set_digest = (SELECT set_digest FROM latest_set)
                        ORDER BY revocation_id
                        """
                    ),
                    {"tenant_id": tenant_id, "caller_id": caller_id},
                )
            ).all()
        assert [tuple(row[:2]) for row in rows] == [(tenant_id, tenant_id)] * 2
        assert {row[2] for row in rows} == {"shared-common", f"{tenant_id}-only"}


@pytest.mark.asyncio
async def test_unrelated_tenant_mutation_keeps_published_view_usable(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    contexts = (
        EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        EvaluationContext("tenant-b", "caller-b", TrustLevel.REVIEWED_TRUSTED, AT),
    )
    for context in contexts:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, context.tenant_id, context.caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    async def decide(context: EvaluationContext):
        async with caller_transaction(
            plugin_trust_postgres.app_factory, context.tenant_id, context.caller_id
        ) as session:
            return await TrustDecisionService(session, FakeVerifier()).evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )

    assert (await decide(contexts[0])).code is DecisionCode.TRUSTED
    assert (await decide(contexts[1])).code is DecisionCode.TRUSTED

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).register_anchor(
            _anchor(
                "tenant-a-caller-key",
                "sha256:" + "5" * 64,
                parent="root",
                scope_type="CALLER",
                scope_id="caller-a",
            ),
            MutationMetadata("tenant-a-mutation", "admin-1", AT, "tenant-a"),
        )

    assert (await decide(contexts[0])).code is DecisionCode.TRUSTED
    assert (await decide(contexts[1])).code is DecisionCode.TRUSTED


@pytest.mark.asyncio
async def test_tenant_b_view_remains_usable_during_tenant_a_head_lock(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    tenant_a = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
    tenant_b = EvaluationContext("tenant-b", "caller-b", TrustLevel.REVIEWED_TRUSTED, AT)
    for context in (tenant_a, tenant_b):
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, context.tenant_id, context.caller_id
        ) as session:
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                context
            )

    async def decide(context: EvaluationContext):
        async with caller_transaction(
            plugin_trust_postgres.app_factory, context.tenant_id, context.caller_id
        ) as session:
            return await TrustDecisionService(session, FakeVerifier()).evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        await session.execute(
            text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton FOR UPDATE")
        )
        concurrent_view = asyncio.create_task(decide(tenant_b))
        await registry.register_anchor(
            _anchor(
                "concurrent-tenant-a-key",
                "sha256:" + "6" * 64,
                parent="root",
                scope_type="CALLER",
                scope_id="caller-a",
            ),
            MutationMetadata("concurrent-tenant-a", "admin-1", AT, "tenant-a"),
        )
        assert (await concurrent_view).code is DecisionCode.TRUSTED

    assert (await decide(tenant_b)).code is DecisionCode.TRUSTED


@pytest.mark.asyncio
async def test_plugin_trust_derived_tables_have_scoped_foreign_keys(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        names = {
            row[0]
            for row in await session.execute(
                text(
                    """
                    SELECT con.conname
                    FROM pg_catalog.pg_constraint con
                    JOIN pg_catalog.pg_class table_class
                      ON table_class.oid = con.conrelid
                    JOIN pg_catalog.pg_namespace namespace
                      ON namespace.oid = table_class.relnamespace
                    WHERE namespace.nspname = 'plugin_trust' AND con.contype = 'f'
                    """
                )
            )
        }

    assert names >= FK_NAMES


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "statement",
    [
        """
        INSERT INTO plugin_trust.audit_records (
          audit_id, request_id, scope_type, scope_id, owner_tenant_id,
          trust_seq, trust_view_revision, event_id, actor_id, action,
          request_digest, occurred_at
        ) VALUES (
          'orphan-audit', 'orphan', 'SYSTEM', 'SYSTEM', 'SYSTEM',
          1, 1, 'missing-event', 'admin', 'TEST', :digest, now()
        )
        """,
        """
        INSERT INTO plugin_trust.outbox (
          event_id, scope_type, scope_id, owner_tenant_id, trust_seq
        ) VALUES ('missing-event', 'SYSTEM', 'SYSTEM', 'SYSTEM', 1)
        """,
        """
        INSERT INTO plugin_trust.revocation_indexes (
          index_digest, index_ref, view_revision, set_digest,
          payload_source, payload_jcs, payload_hash, created_at
        ) VALUES (
          :digest, 'plugin-trust:revocation-index:999', 999, :digest,
          '{}', '{}'::bytea, :digest, now()
        )
        """,
        """
        INSERT INTO plugin_trust.revocation_set_memberships (
          owner_tenant_id, set_digest, created_at
        ) VALUES ('SYSTEM', :digest, now())
        """,
        """
        INSERT INTO plugin_trust.revocation_index_entries (
          owner_tenant_id, set_digest, revocation_id, scope_type, scope_id,
          subject_type, subject_id, plugin_id, artifact_digest, anchor_fingerprint,
          effective_at, fact_owner_tenant_id, trust_seq
        ) VALUES (
          'SYSTEM', :digest, 'missing-revocation', 'SYSTEM', 'SYSTEM',
          'ARTIFACT', 'plugin-a', 'plugin-a', :digest, NULL,
          now(), 'SYSTEM', 1
        )
        """,
        """
        INSERT INTO plugin_trust.consumer_inbox (
          consumer_name, scope_type, scope_id, owner_tenant_id,
          trust_seq, event_id, payload_hash
        ) VALUES ('orphan', 'SYSTEM', 'SYSTEM', 'SYSTEM', 1, 'missing-event', 'bad')
        """,
    ],
)
async def test_orphan_derived_facts_are_rejected(plugin_trust_postgres, statement: str) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        with pytest.raises(DBAPIError):
            async with session.begin_nested():
                await session.execute(text(statement), {"digest": DIGEST})
