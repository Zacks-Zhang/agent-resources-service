from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes

from ._time import zulu
from .contracts import TrustContractError, digest_value, validate_view
from .view import RegistrySigner, RevocationIndex, visible_anchor_ids_are_unique


@dataclass(frozen=True, slots=True)
class ViewContext:
    context_scope_type: str
    context_scope_id: str
    owner_tenant_id: str
    tenant_id: str
    caller_id: str
    now: datetime


@dataclass(frozen=True, slots=True)
class ViewSnapshot:
    view: dict[str, Any]
    index: RevocationIndex
    policies: list[dict[str, Any]]
    anchors: list[dict[str, Any]]
    revocations: list[dict[str, Any]]
    heads: list[dict[str, Any]]


def payload_text(value: dict[str, Any]) -> str:
    return canonical_bytes(value).decode("utf-8")


class ViewBuilder:
    def __init__(self, session: AsyncSession, signer: RegistrySigner) -> None:
        self.session = session
        self.signer = signer

    async def snapshot(self, context: ViewContext) -> ViewSnapshot | None:
        await self._set_context(context.tenant_id, context.caller_id)
        revision, policies, anchors, revocations, heads = await self._read_state()
        if revision < 1 or not policies:
            return None
        index = RevocationIndex.build(revocations, revision)
        unsigned = {
            "view_schema_version": 1,
            "view_revision": revision,
            "issued_at": zulu(context.now),
            "expires_at": zulu(context.now + timedelta(seconds=60)),
            "scope_revisions": heads,
            "policy_digests": self._policy_digests(policies),
            "anchor_states": self._anchor_states(anchors),
            "revocation_watermark": heads,
            "revocation_index_ref": index.ref,
            "revocation_index_digest": index.digest,
        }
        signature = self.signer.sign_view(dict(unsigned))
        view = validate_view({**unsigned, "registry_signature": signature})
        await self._persist(view, index, context)
        return ViewSnapshot(
            view,
            index,
            policies,
            anchors,
            revocations,
            heads,
        )

    async def _read_state(
        self,
    ) -> tuple[
        int,
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
    ]:
        row = (
            await self.session.execute(
                text(
                    """
                    WITH latest_anchors AS (
                        SELECT DISTINCT ON (
                          owner_tenant_id, scope_type, scope_id, anchor_id
                        )
                          anchor_id, payload_source, record_revision
                        FROM plugin_trust.anchors
                        ORDER BY owner_tenant_id, scope_type, scope_id,
                                 anchor_id, record_revision DESC
                    )
                    SELECT
                      head.view_revision,
                      ARRAY(
                        SELECT payload_source FROM plugin_trust.policies
                        ORDER BY record_revision
                      )::text[],
                      ARRAY(
                        SELECT payload_source FROM latest_anchors
                        ORDER BY anchor_id
                      )::text[],
                      ARRAY(
                        SELECT payload_source FROM plugin_trust.revocations
                        ORDER BY recorded_at, revocation_id
                      )::text[],
                      COALESCE((
                        SELECT jsonb_agg(jsonb_build_object(
                          'scope_type', scope_type,
                          'scope_id', scope_id,
                          'trust_seq', trust_seq
                        ) ORDER BY scope_type, scope_id)::text
                        FROM plugin_trust.scope_heads
                      ), '[]')
                    FROM plugin_trust.registry_heads head
                    WHERE singleton
                    """
                )
            )
        ).one()
        return (
            row[0],
            [json.loads(item) for item in row[1]],
            [json.loads(item) for item in row[2]],
            [json.loads(item) for item in row[3]],
            json.loads(row[4]),
        )

    @staticmethod
    def _policy_digests(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
        latest: dict[tuple[str, str, str], dict[str, Any]] = {}
        for policy in policies:
            key = (policy["scope_type"], policy["scope_id"], policy["policy_id"])
            if key not in latest or policy["policy_version"] > latest[key]["policy_version"]:
                latest[key] = policy
        return [
            {
                "policy_id": item["policy_id"],
                "policy_version": item["policy_version"],
                "policy_digest": item["policy_digest"],
            }
            for _, item in sorted(latest.items())
        ]

    @staticmethod
    def _anchor_states(anchors: list[dict[str, Any]]) -> list[dict[str, Any]]:
        states = [
            {
                "anchor_id": item["anchor_id"],
                "public_key_fingerprint": item["public_key_fingerprint"],
                "state": item["state"],
            }
            for item in sorted(anchors, key=lambda item: cast(str, item["anchor_id"]))
        ]
        if not visible_anchor_ids_are_unique(states):
            raise TrustContractError("plugin-trust-anchor")
        return states

    async def _persist(
        self, view: dict[str, Any], index: RevocationIndex, context: ViewContext
    ) -> None:
        set_payload = {"schema_version": 1, "revocations": list(index.revocations)}
        set_digest = digest_value(set_payload)
        values = {
            "revision": view["view_revision"],
            "context_scope_type": context.context_scope_type,
            "context_scope_id": context.context_scope_id,
            "owner_tenant_id": context.owner_tenant_id,
            "payload_source": payload_text(view),
            "payload_jcs": canonical_bytes(view),
            "payload_hash": digest_value(view),
            "index_ref": index.ref,
            "index_digest": index.digest,
            "set_digest": set_digest,
            "index_payload_source": payload_text(index.payload),
            "index_payload_jcs": canonical_bytes(index.payload),
            "set_created_at": context.now,
            "membership_owner_tenant_id": context.owner_tenant_id,
            "signature": view["registry_signature"],
            "issued_at": context.now,
            "expires_at": context.now + timedelta(seconds=60),
        }
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.revocation_sets (set_digest, created_at)
                VALUES (:set_digest, :set_created_at)
                ON CONFLICT DO NOTHING
                """
            ),
            values,
        )
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.revocation_indexes (
                    index_digest, index_ref, view_revision, set_digest,
                    payload_source, payload_jcs, payload_hash, created_at
                ) VALUES (
                    :index_digest, :index_ref, :revision, :set_digest,
                    :index_payload_source, :index_payload_jcs, :index_digest, :set_created_at
                ) ON CONFLICT DO NOTHING
                """
            ),
            values,
        )
        inserted_membership = cast(
            CursorResult[Any],
            await self.session.execute(
                text(
                    """
                    INSERT INTO plugin_trust.revocation_set_memberships (
                        owner_tenant_id, set_digest, created_at
                    ) VALUES (
                        :membership_owner_tenant_id, :set_digest, :set_created_at
                    ) ON CONFLICT DO NOTHING
                    """
                ),
                values,
            ),
        )
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.view_revisions (view_revision, owner_tenant_id)
                VALUES (:revision, :owner_tenant_id)
                ON CONFLICT DO NOTHING
                """
            ),
            values,
        )
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.views (
                    view_revision, context_scope_type, context_scope_id,
                    owner_tenant_id, payload_source, payload_jcs, payload_hash,
                    revocation_index_ref, revocation_index_digest,
                    registry_signature, issued_at, expires_at
                ) VALUES (
                    :revision, :context_scope_type, :context_scope_id,
                    :owner_tenant_id, :payload_source, :payload_jcs, :payload_hash,
                    :index_ref, :index_digest, :signature, :issued_at, :expires_at
                ) ON CONFLICT (
                    view_revision, context_scope_type, context_scope_id,
                    owner_tenant_id
                ) DO UPDATE SET
                    owner_tenant_id = EXCLUDED.owner_tenant_id,
                    payload_source = EXCLUDED.payload_source,
                    payload_jcs = EXCLUDED.payload_jcs,
                    payload_hash = EXCLUDED.payload_hash,
                    revocation_index_ref = EXCLUDED.revocation_index_ref,
                    revocation_index_digest = EXCLUDED.revocation_index_digest,
                    registry_signature = EXCLUDED.registry_signature,
                    issued_at = EXCLUDED.issued_at,
                    expires_at = EXCLUDED.expires_at
                """
            ),
            values,
        )
        if inserted_membership.rowcount == 0:
            return
        for item in index.revocations:
            await self.session.execute(
                text(
                    """
                    INSERT INTO plugin_trust.revocation_index_entries (
                        owner_tenant_id, set_digest, revocation_id, scope_type, scope_id,
                        subject_type, subject_id, plugin_id, artifact_digest,
                        anchor_fingerprint, effective_at, fact_owner_tenant_id, trust_seq
                    ) VALUES (
                        :membership_owner_tenant_id, :set_digest, :revocation_id,
                        :scope_type, :scope_id,
                        :subject_type, :subject_id, :plugin_id, :artifact_digest,
                        :anchor_fingerprint, :effective_at, :fact_owner_tenant_id, :trust_seq
                    ) ON CONFLICT DO NOTHING
                    """
                ),
                values
                | {
                    "revocation_id": item["revocation_id"],
                    "scope_type": item["scope_type"],
                    "scope_id": item["scope_id"],
                    "subject_type": item["subject_type"],
                    "subject_id": item["subject_id"],
                    "plugin_id": item["plugin_id"],
                    "artifact_digest": item["artifact_digest"],
                    "anchor_fingerprint": item["anchor_fingerprint"],
                    "effective_at": datetime.fromisoformat(
                        item["effective_at"].replace("Z", "+00:00")
                    ),
                    "fact_owner_tenant_id": (
                        "SYSTEM" if item["scope_type"] == "SYSTEM" else context.owner_tenant_id
                    ),
                    "trust_seq": item["trust_seq"],
                },
            )

    async def _set_context(self, tenant_id: str, caller_id: str) -> None:
        await self.session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        await self.session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": caller_id},
        )
