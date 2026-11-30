from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from integration.plugin_trust.runtime import (
    FakeSigner,
    FakeVerifier,
    caller_transaction,
    plugin_trust_postgres,
)
from integration.plugin_trust.test_trust_registry import _artifact, _seed
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.contracts.canonicalization import canonical_bytes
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
from ars.plugin_runtime.trust.contracts import digest_value

__all__ = ["plugin_trust_postgres"]

AT = datetime(2026, 11, 30, tzinfo=UTC)
TENANT_CONTEXT = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
SCOPED_TABLES = {
    "anchor_identities",
    "anchors",
    "audit_records",
    "consumer_conflicts",
    "consumer_cursors",
    "consumer_gaps",
    "consumer_inbox",
    "events",
    "outbox",
    "policies",
    "request_receipts",
    "revocation_index_entries",
    "revocations",
    "scope_heads",
    "views",
}


def _tenant_policy(*, version: int, runtime: str, signature: str) -> dict[str, Any]:
    value: dict[str, Any] = {
        "policy_id": "tenant-policy",
        "policy_version": version,
        "scope_type": "TENANT",
        "scope_id": "tenant-a",
        "trust_seq": version,
        "status": "ACTIVE",
        "valid_from": "2026-11-29T00:00:00Z",
        "valid_until": "2026-12-01T00:00:00Z",
        "minimum_trust_level": "REVIEWED_TRUSTED",
        "allowed_runtime": [runtime],
        "signature_algorithm_allowlist": ["EdDSA"],
        "required_signatures": 1,
        "allowed_anchor_ids": ["key-a"],
        "signer_anchor_id": "key-a",
        "policy_digest": "sha256:" + ("a" if version == 1 else "f") * 64,
        "policy_signature": signature,
    }
    if version > 1:
        value["supersedes_revision"] = version - 1
    return value


async def _publish_and_evaluate(plugin_trust_postgres, *, expected: DecisionCode) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
            TENANT_CONTEXT
        )

    async with caller_transaction(
        plugin_trust_postgres.app_factory, "tenant-a", "caller-a"
    ) as session:
        decision = await TrustDecisionService(session, FakeVerifier()).evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=TENANT_CONTEXT,
        )
    assert decision.code is expected


@pytest.mark.asyncio
async def test_cross_tenant_policy_injection_is_blocked_before_authoritative_signing(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))

    async with caller_transaction(plugin_trust_postgres.admin_factory, "tenant-a", "*") as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        sequence = await registry.next_trust_seq(
            TrustScope("TENANT", "tenant-a"), tenant_id="tenant-a"
        )
        legitimate = _tenant_policy(
            version=1,
            runtime="L1_DECLARATIVE",
            signature="header.payload.signature",
        )
        legitimate["trust_seq"] = sequence
        await registry.register_policy(
            legitimate,
            MutationMetadata("tenant-a-policy-v1", "tenant-a-admin", AT, "tenant-a"),
        )

    await _publish_and_evaluate(plugin_trust_postgres, expected=DecisionCode.RUNTIME_DENIED)

    injected = _tenant_policy(
        version=2,
        runtime="L2_APKG",
        signature="evil.payload.signature",
    )
    async with caller_transaction(plugin_trust_postgres.admin_factory, "tenant-b", "*") as session:
        with pytest.raises(DBAPIError, match="row-level security|check constraint"):
            async with session.begin_nested():
                await session.execute(
                    text(
                        """
                        INSERT INTO plugin_trust.policies (
                          policy_id, policy_version, scope_type, scope_id, owner_tenant_id,
                          trust_seq, status, minimum_trust_level, signer_anchor_id,
                          policy_digest, policy_signature, view_revision, payload_source,
                          payload_jcs, payload_hash, created_at
                        ) VALUES (
                          :policy_id, :policy_version, 'TENANT', 'tenant-a', 'tenant-b',
                          :trust_seq, :status, :minimum_trust_level, :signer_anchor_id,
                          :policy_digest, :policy_signature, 2, :payload_source,
                          :payload_jcs, :payload_hash, :created_at
                        )
                        """
                    ),
                    {
                        **injected,
                        "payload_source": canonical_bytes(injected).decode("utf-8"),
                        "payload_jcs": canonical_bytes(injected),
                        "payload_hash": digest_value(injected),
                        "created_at": AT,
                    },
                )

    await _publish_and_evaluate(plugin_trust_postgres, expected=DecisionCode.RUNTIME_DENIED)


@pytest.mark.asyncio
async def test_every_scoped_table_has_canonical_identity_and_forced_rls(
    plugin_trust_postgres,
) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        rows = (
            await session.execute(
                text(
                    """
                    SELECT table_class.relname,
                           table_class.relrowsecurity,
                           table_class.relforcerowsecurity,
                           COALESCE(bool_or(con.conname = 'scope_identity_canonical'), false),
                           COALESCE(bool_or(policy.polname = 'caller_isolation'), false),
                           COALESCE(bool_or(policy.polname = 'caller_read'), false)
                    FROM pg_catalog.pg_class table_class
                    JOIN pg_catalog.pg_namespace namespace
                      ON namespace.oid = table_class.relnamespace
                    LEFT JOIN pg_catalog.pg_constraint con
                      ON con.conrelid = table_class.oid
                    LEFT JOIN pg_catalog.pg_policy policy
                      ON policy.polrelid = table_class.oid
                    WHERE namespace.nspname = 'plugin_trust'
                      AND table_class.relkind = 'r'
                    GROUP BY table_class.oid, table_class.relname,
                             table_class.relrowsecurity, table_class.relforcerowsecurity
                    """
                )
            )
        ).all()

    actual = {row[0]: tuple(row[1:]) for row in rows if row[0] in SCOPED_TABLES}
    assert set(actual) == SCOPED_TABLES
    assert all(value == (True, True, True, True, True) for value in actual.values())
