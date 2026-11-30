from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from .contracts import TrustContractError


async def set_context(session: AsyncSession, tenant_id: str, caller_id: str) -> None:
    await session.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_id},
    )
    await session.execute(
        text("SELECT set_config('app.caller_id', :caller_id, true)"),
        {"caller_id": caller_id},
    )


async def insert_anchor_identity(
    session: AsyncSession,
    value: dict[str, Any],
    owner_tenant_id: str,
    *,
    parse_time,
) -> None:
    parameters = {
        "anchor_id": value["anchor_id"],
        "scope_type": value["scope_type"],
        "scope_id": value["scope_id"],
        "owner_tenant_id": owner_tenant_id,
        "kind": value["kind"],
        "public_key_fingerprint": value["public_key_fingerprint"],
        "parent_anchor_id": value["parent_anchor_id"],
        "not_before": parse_time(value["not_before"]),
        "not_after": parse_time(value["not_after"]),
    }
    inserted = await session.execute(
        text(
            """
            INSERT INTO plugin_trust.anchor_identities (
              anchor_id, scope_type, scope_id, owner_tenant_id, kind,
              public_key_fingerprint, parent_anchor_id, not_before, not_after
            ) VALUES (
              :anchor_id, :scope_type, :scope_id, :owner_tenant_id, :kind,
              :public_key_fingerprint, :parent_anchor_id, :not_before, :not_after
            ) ON CONFLICT DO NOTHING RETURNING anchor_id
            """
        ),
        parameters,
    )
    if inserted.scalar_one_or_none() is not None:
        return
    existing = (
        await session.execute(
            text(
                """
                SELECT scope_type, scope_id, owner_tenant_id, kind,
                  public_key_fingerprint, parent_anchor_id, not_before, not_after
                FROM plugin_trust.anchor_identities
                WHERE owner_tenant_id = :owner_tenant_id
                  AND scope_type = :scope_type AND scope_id = :scope_id
                  AND anchor_id = :anchor_id
                """
            ),
            parameters,
        )
    ).one()
    expected = (
        parameters["scope_type"],
        parameters["scope_id"],
        parameters["owner_tenant_id"],
        parameters["kind"],
        parameters["public_key_fingerprint"],
        parameters["parent_anchor_id"],
        parameters["not_before"],
        parameters["not_after"],
    )
    if tuple(existing) != expected:
        raise TrustContractError("plugin-trust-anchor")


def policy_insert():
    return text(
        """
        INSERT INTO plugin_trust.policies (
          policy_id, policy_version, scope_type, scope_id, owner_tenant_id,
          trust_seq, status, minimum_trust_level, signer_anchor_id,
          policy_digest, policy_signature, view_revision, payload_source,
          payload_jcs, payload_hash, created_at
        ) VALUES (
          :policy_id, :policy_version, :scope_type, :scope_id, :owner_tenant_id,
          :trust_seq, :status, :minimum_trust_level, :signer_anchor_id,
          :policy_digest, :policy_signature, :view_revision, :payload_source,
          :payload_jcs, :payload_hash, :created_at
        )
        """
    )


def anchor_insert():
    return text(
        """
        INSERT INTO plugin_trust.anchors (
          anchor_id, scope_type, scope_id, owner_tenant_id, kind,
          public_key_fingerprint, parent_anchor_id, state, not_before,
          not_after, retire_at, revocation_id, trust_seq, view_revision,
          payload_source, payload_jcs, payload_hash, created_at
        ) VALUES (
          :anchor_id, :scope_type, :scope_id, :owner_tenant_id, :kind,
          :public_key_fingerprint, :parent_anchor_id, :state, :not_before,
          :not_after, :retire_at, :revocation_id, :trust_seq, :view_revision,
          :payload_source, :payload_jcs, :payload_hash, :created_at
        )
        """
    )


def revocation_insert():
    return text(
        """
        INSERT INTO plugin_trust.revocations (
          revocation_id, scope_type, scope_id, owner_tenant_id, subject_type,
          subject_id, plugin_id, artifact_digest, anchor_fingerprint, reason,
          evidence_ref, recorded_at, effective_at, trust_seq,
          trust_view_revision, request_id, created_by, payload_source,
          payload_jcs, payload_hash
        ) VALUES (
          :revocation_id, :scope_type, :scope_id, :owner_tenant_id, :subject_type,
          :subject_id, :plugin_id, :artifact_digest, :anchor_fingerprint, :reason,
          :evidence_ref, :recorded_at, :effective_at, :trust_seq,
          :view_revision, :request_id, :created_by, :payload_source,
          :payload_jcs, :payload_hash
        )
        """
    )
