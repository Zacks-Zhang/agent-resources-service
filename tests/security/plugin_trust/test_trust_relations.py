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
    "revocation_index_revocation_fk",
    "revocation_index_view_fk",
    "views_revision_fk",
}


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
                           JOIN caller_sets set ON set.set_digest = entry.set_digest),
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
                            'revocation_index_set_lookup'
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
