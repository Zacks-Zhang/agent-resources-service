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
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    MutationMetadata,
    TrustLevel,
    TrustRegistry,
    TrustScope,
)

__all__ = ["plugin_trust_postgres"]

AT = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)
DIGEST = "sha256:" + "a" * 64


def _anchor() -> dict[str, Any]:
    return {
        "anchor_id": "rls-root",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "kind": "ROOT",
        "public_key_fingerprint": "sha256:" + "0" * 64,
        "parent_anchor_id": None,
        "state": "ACTIVE",
        "not_before": "2026-11-29T00:00:00Z",
        "not_after": "2026-12-01T00:00:00Z",
        "retire_at": None,
        "revocation_id": None,
    }


def _policy(scope_type: str, scope_id: str, sequence: int, policy_id: str) -> dict[str, Any]:
    return {
        "policy_id": policy_id,
        "policy_version": 1,
        "scope_type": scope_type,
        "scope_id": scope_id,
        "trust_seq": sequence,
        "status": "ACTIVE",
        "valid_from": "2026-11-29T00:00:00Z",
        "valid_until": "2026-12-01T00:00:00Z",
        "minimum_trust_level": "REVIEWED_TRUSTED",
        "allowed_runtime": ["L2_APKG"],
        "signature_algorithm_allowlist": ["EdDSA"],
        "required_signatures": 1,
        "allowed_anchor_ids": ["rls-key"],
        "signer_anchor_id": "rls-root" if scope_type == "SYSTEM" else "rls-key",
        "policy_digest": DIGEST,
        "policy_signature": "header.payload.signature",
    }


async def _register_scope_policy(
    registry: TrustRegistry,
    scope_type: str,
    scope_id: str,
    *,
    tenant_id: str | None,
    suffix: str,
) -> None:
    sequence = await registry.next_trust_seq(TrustScope(scope_type, scope_id), tenant_id=tenant_id)
    await registry.register_policy(
        _policy(scope_type, scope_id, sequence, f"policy-{suffix}"),
        MutationMetadata(f"request-{suffix}", "admin-1", AT, tenant_id),
    )


@pytest.mark.asyncio
async def test_postgres_rls_and_least_privilege_isolate_trust_truth(plugin_trust_postgres) -> None:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        root = _anchor()
        await registry.register_anchor(root, MutationMetadata("rls-root-request", "admin-1", AT))
        await registry.register_anchor(
            {
                **root,
                "anchor_id": "rls-key",
                "kind": "SIGNING_KEY",
                "parent_anchor_id": "rls-root",
                "public_key_fingerprint": "sha256:" + "1" * 64,
            },
            MutationMetadata("rls-key-request", "admin-1", AT),
        )
        await _register_scope_policy(
            registry, "SYSTEM", "SYSTEM", tenant_id=None, suffix="rls-system"
        )
        await _register_scope_policy(
            registry, "TENANT", "tenant-a", tenant_id="tenant-a", suffix="rls-tenant-a"
        )
        await _register_scope_policy(
            registry, "CALLER", "caller-a", tenant_id="tenant-a", suffix="rls-caller-a"
        )
        await _register_scope_policy(
            registry, "CALLER", "caller-b", tenant_id="tenant-a", suffix="rls-caller-b"
        )

    async with caller_transaction(
        plugin_trust_postgres.app_factory, "tenant-a", "caller-a"
    ) as session:
        visible = list(
            await session.execute(
                text(
                    "SELECT policy_id, scope_type, scope_id "
                    "FROM plugin_trust.policies "
                    "WHERE policy_id LIKE 'policy-rls-%' ORDER BY policy_id"
                )
            )
        )
        assert visible == [
            ("policy-rls-caller-a", "CALLER", "caller-a"),
            ("policy-rls-system", "SYSTEM", "SYSTEM"),
            ("policy-rls-tenant-a", "TENANT", "tenant-a"),
        ]
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        accepted = await registry.current_view(
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)
        )
        assert accepted.view_revision > 0
        decision = await registry.evaluate(
            artifact={
                "plugin_id": "plugin-a",
                "version": "1.0.0",
                "runtime": "L2_APKG",
                "spi_major": 1,
                "spi_minor": 0,
                "artifact_digest": "sha256:" + "a" * 64,
                "sbom_digest": "sha256:" + "b" * 64,
                "provenance_digest": "sha256:" + "c" * 64,
                "signer_key_ids": ["rls-key"],
                "signing_time": "2026-11-30T00:00:00Z",
            },
            signatures=[ArtifactSignature("rls-key", "EdDSA")],
            context=EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
        assert decision.code is DecisionCode.TRUSTED
        with pytest.raises(DBAPIError, match="permission denied"):
            await session.execute(
                text(
                    "UPDATE plugin_trust.policies SET status = 'WITHDRAWN' "
                    "WHERE policy_id = 'policy-rls-caller-b'"
                )
            )

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        with pytest.raises(DBAPIError, match="permission denied"):
            await session.execute(
                text(
                    "UPDATE plugin_trust.policies SET status = 'WITHDRAWN' "
                    "WHERE policy_id = 'policy-rls-caller-b'"
                )
            )

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "tenant-a", "caller-a"
    ) as session:
        with pytest.raises(DBAPIError, match="row-level security"):
            await session.execute(
                text("""
                INSERT INTO plugin_trust.request_receipts (
                    request_id, scope_type, scope_id, owner_tenant_id, operation,
                    payload_digest, event_id, trust_seq, view_revision, result_source, created_at
                ) VALUES (
                    'foreign-write', 'CALLER', 'caller-b', 'tenant-a', 'POLICY',
                    :digest, 'foreign-event', 1, 1, '{}', now()
                )
            """),
                {"digest": DIGEST},
            )

    for tenant, caller in ((None, None), ("tenant-a", None), (None, "caller-a"), ("", "")):
        statement = ["BEGIN"]
        if tenant is not None:
            statement.append("SELECT set_config('app.tenant_id', :tenant, true)")
        if caller is not None:
            statement.append("SELECT set_config('app.caller_id', :caller, true)")
        statement.append("SELECT count(*) FROM plugin_trust.policies")
        async with plugin_trust_postgres.app_factory() as session, session.begin():
            for item in statement[1:-1]:
                await session.execute(
                    text(item),
                    {"tenant": tenant, "caller": caller},
                )
            count = (await session.execute(text(statement[-1]))).scalar_one()
            assert count == 0
