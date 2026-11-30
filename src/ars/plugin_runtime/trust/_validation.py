from __future__ import annotations

import json
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from .contracts import TrustContractError

_ANCHOR_TRANSITIONS = {
    "STAGED": {"STAGED", "ACTIVE", "RETIRING", "REVOKED", "EXPIRED"},
    "ACTIVE": {"ACTIVE", "RETIRING", "REVOKED", "EXPIRED"},
    "RETIRING": {"RETIRING", "REVOKED", "EXPIRED"},
    "REVOKED": {"REVOKED"},
    "EXPIRED": {"EXPIRED"},
}


class RegistryValidator:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def validate_subject(
        self, operation: str, value: dict[str, Any], owner_tenant_id: str
    ) -> None:
        if operation == "ANCHOR":
            await self._validate_anchor_parent(value)
        elif operation == "POLICY":
            await self._validate_policy_anchors(value, owner_tenant_id)
        else:
            await self._validate_revocation_subject(value, owner_tenant_id)

    async def _current_anchors(self) -> dict[str, dict[str, Any]]:
        rows = [
            json.loads(row[0])
            for row in await self.session.execute(
                text(
                    """
                    SELECT payload_source FROM (
                        SELECT payload_source,
                          row_number() OVER (
                            PARTITION BY owner_tenant_id, scope_type, scope_id, anchor_id
                            ORDER BY record_revision DESC
                          ) AS rank
                        FROM plugin_trust.anchors
                    ) latest WHERE rank = 1
                    """
                )
            )
        ]
        current: dict[str, dict[str, Any]] = {}
        for item in rows:
            anchor_id = cast(str, item["anchor_id"])
            if anchor_id in current:
                raise TrustContractError("plugin-trust-anchor")
            current[anchor_id] = item
        return current

    async def _validate_anchor_parent(self, value: dict[str, Any]) -> None:
        anchors = await self._current_anchors()
        current = anchors.get(cast(str, value["anchor_id"]))
        if current is not None:
            if (current["scope_type"], current["scope_id"]) != (
                value["scope_type"],
                value["scope_id"],
            ):
                raise TrustContractError("plugin-trust-anchor")
            if value["state"] not in _ANCHOR_TRANSITIONS[current["state"]]:
                raise TrustContractError("plugin-trust-anchor")
        parent_id = value["parent_anchor_id"]
        if parent_id is None:
            return
        parent = anchors.get(cast(str, parent_id))
        terminal = value["state"] in {"REVOKED", "EXPIRED"}
        if parent is None or (parent["state"] not in {"ACTIVE", "RETIRING"} and not terminal):
            raise TrustContractError("plugin-trust-anchor")
        rank = {"SYSTEM": 0, "TENANT": 1, "CALLER": 2}
        if rank[parent["scope_type"]] > rank[value["scope_type"]]:
            raise TrustContractError("plugin-trust-anchor")
        if (
            value["scope_type"] == "TENANT"
            and parent["scope_type"] == "TENANT"
            and parent["scope_id"] != value["scope_id"]
        ):
            raise TrustContractError("plugin-trust-anchor")
        if (
            value["scope_type"] == "CALLER"
            and parent["scope_type"] == "CALLER"
            and parent["scope_id"] != value["scope_id"]
        ):
            raise TrustContractError("plugin-trust-anchor")

    async def _validate_policy_anchors(self, value: dict[str, Any], owner_tenant_id: str) -> None:
        anchors = await self._current_anchors()
        signer = anchors.get(cast(str, value["signer_anchor_id"]))
        if signer is None:
            raise TrustContractError("plugin-trust-policy")
        if value["scope_type"] == "SYSTEM":
            valid_signer = signer["kind"] == "ROOT" and signer["scope_type"] == "SYSTEM"
        else:
            valid_signer = signer["kind"] == "SIGNING_KEY" and signer["scope_type"] == "SYSTEM"
        if not valid_signer:
            raise TrustContractError("plugin-trust-policy")
        if any(anchor_id not in anchors for anchor_id in value["allowed_anchor_ids"]):
            raise TrustContractError("plugin-trust-policy")
        previous = (
            await self.session.execute(
                text(
                    """
                    SELECT policy_version FROM plugin_trust.policies
                    WHERE scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                      AND policy_id = :policy_id ORDER BY policy_version DESC LIMIT 1
                    """
                ),
                value | {"owner_tenant_id": owner_tenant_id},
            )
        ).scalar_one_or_none()
        if value["policy_version"] == 1 and previous is not None:
            raise TrustContractError("plugin-trust-policy")
        if value["policy_version"] > 1 and previous != value["policy_version"] - 1:
            raise TrustContractError("plugin-trust-policy")

    async def _validate_revocation_subject(
        self, value: dict[str, Any], owner_tenant_id: str
    ) -> None:
        if value["subject_type"] == "POLICY":
            policy_id, version = value["subject_id"].rsplit("@", 1)
            exists = await self.session.execute(
                text(
                    """
                    SELECT 1 FROM plugin_trust.policies
                    WHERE policy_id = :policy_id AND policy_version = :version
                      AND scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                    """
                ),
                {
                    "policy_id": policy_id,
                    "version": int(version),
                    "scope_type": value["scope_type"],
                    "scope_id": value["scope_id"],
                    "owner_tenant_id": owner_tenant_id,
                },
            )
            if exists.scalar_one_or_none() is None:
                raise TrustContractError("plugin-artifact-revocation")
            return
        if value["subject_type"] == "ARTIFACT":
            return
        matches = [
            item
            for item in (await self._current_anchors()).values()
            if item["public_key_fingerprint"] == value["anchor_fingerprint"]
            and item["anchor_id"] == value["subject_id"]
        ]
        expected = "SIGNING_KEY" if value["subject_type"] == "SIGNING_KEY" else "ROOT"
        if len(matches) != 1 or matches[0]["kind"] != expected:
            raise TrustContractError("plugin-artifact-revocation")
