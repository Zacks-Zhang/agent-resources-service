from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from contract.plugin_trust.test_trust_evaluation import _policy
from integration.plugin_trust.runtime import (
    FakeSigner,
    FakeVerifier,
    caller_transaction,
    plugin_trust_postgres,
)
from integration.plugin_trust.test_trust_registry import _seed
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.plugin_runtime.trust import MutationMetadata, TrustRegistry, TrustScope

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
        INSERT INTO plugin_trust.revocation_index_entries (
          view_revision, context_scope_type, context_scope_id, owner_tenant_id,
          revocation_id, scope_type, scope_id, subject_type, subject_id,
          plugin_id, artifact_digest, anchor_fingerprint, effective_at,
          fact_owner_tenant_id, trust_seq
        ) VALUES (
          999, 'SYSTEM', 'SYSTEM', 'SYSTEM', 'missing-revocation',
          'SYSTEM', 'SYSTEM', 'ARTIFACT', 'plugin-a', 'plugin-a', :digest,
          NULL, now(), 'SYSTEM', 1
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
