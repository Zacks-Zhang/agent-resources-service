from __future__ import annotations

import json
from typing import cast

import pytest
from contract.plugin_trust.test_trust_evaluation import (
    _anchor,
    _policy,
    _revocation,
)
from sqlalchemy.ext.asyncio import AsyncSession

from ars.plugin_runtime.trust import TrustContractError
from ars.plugin_runtime.trust._mutation_store import context_for
from ars.plugin_runtime.trust._validation import RegistryValidator


class ScalarResult:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value


class ScalarSession:
    def __init__(self, value):
        self.value = value

    async def execute(self, statement, parameters=None):
        del statement, parameters
        return ScalarResult(self.value)


class RowsSession:
    def __init__(self, rows):
        self.rows = rows

    async def execute(self, statement, parameters=None):
        del statement, parameters
        return self.rows


def test_context_for_rejects_unknown_or_unowned_scopes() -> None:
    for scope_type, scope_id, tenant in (
        ("UNKNOWN", "x", None),
        ("SYSTEM", "other", None),
        ("TENANT", "tenant", "other-tenant"),
        ("CALLER", "caller", None),
    ):
        with pytest.raises(TrustContractError):
            context_for(scope_type, scope_id, tenant)


@pytest.mark.asyncio
async def test_visible_anchor_id_must_be_unambiguous_across_scopes() -> None:
    first = _anchor(
        "shared",
        "sha256:" + "1" * 64,
        parent="root",
        scope_type="SYSTEM",
        scope_id="SYSTEM",
    )
    second = {
        **first,
        "public_key_fingerprint": "sha256:" + "2" * 64,
        "scope_type": "CALLER",
        "scope_id": "caller-a",
    }
    validator = RegistryValidator(
        cast(
            AsyncSession,
            RowsSession([(json.dumps(first),), (json.dumps(second),)]),
        )
    )
    with pytest.raises(TrustContractError):
        await validator._current_anchors()


@pytest.mark.asyncio
async def test_anchor_parent_rank_and_scope_mismatches_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = RegistryValidator(cast(AsyncSession, ScalarSession(None)))
    root = _anchor("root", "sha256:" + "0" * 64, parent=None)
    tenant_parent = _anchor(
        "tenant-parent",
        "sha256:" + "1" * 64,
        parent="root",
        scope_type="TENANT",
        scope_id="tenant-a",
    )
    caller_parent = _anchor(
        "caller-parent",
        "sha256:" + "2" * 64,
        parent="tenant-parent",
        scope_type="CALLER",
        scope_id="caller-a",
    )

    def current(anchors: list[dict]):
        async def load():
            return {item["anchor_id"]: item for item in anchors}

        return load

    monkeypatch.setattr(validator, "_current_anchors", current([root]))
    with pytest.raises(TrustContractError):
        await validator._validate_anchor_parent(
            _anchor("missing", "sha256:" + "3" * 64, parent="absent")
        )
    with pytest.raises(TrustContractError):
        await validator._validate_anchor_parent(
            _anchor(
                "root",
                "sha256:" + "3" * 64,
                parent="root",
                scope_type="CALLER",
                scope_id="caller-a",
            )
        )

    monkeypatch.setattr(validator, "_current_anchors", current([root, caller_parent]))
    with pytest.raises(TrustContractError):
        await validator._validate_anchor_parent(
            _anchor("rank", "sha256:" + "4" * 64, parent="caller-parent")
        )

    monkeypatch.setattr(validator, "_current_anchors", current([root, tenant_parent]))
    wrong_tenant = _anchor(
        "tenant-child",
        "sha256:" + "5" * 64,
        parent="tenant-parent",
        scope_type="TENANT",
        scope_id="tenant-b",
    )
    with pytest.raises(TrustContractError):
        await validator._validate_anchor_parent(wrong_tenant)

    monkeypatch.setattr(
        validator, "_current_anchors", current([root, tenant_parent, caller_parent])
    )
    wrong_caller = _anchor(
        "caller-child",
        "sha256:" + "6" * 64,
        parent="caller-parent",
        scope_type="CALLER",
        scope_id="caller-b",
    )
    with pytest.raises(TrustContractError):
        await validator._validate_anchor_parent(wrong_caller)


@pytest.mark.asyncio
async def test_policy_signer_allowed_anchor_and_lineage_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _anchor("root", "sha256:" + "0" * 64, parent=None)
    key = _anchor("key-a", "sha256:" + "2" * 64, parent="root")
    policy_key = _anchor("policy-key", "sha256:" + "9" * 64, parent="root")
    validator = RegistryValidator(cast(AsyncSession, ScalarSession(None)))
    system_policy = {
        **_policy("SYSTEM", "SYSTEM"),
        "signer_anchor_id": "root",
        "allowed_anchor_ids": ["key-a"],
    }

    async def current():
        return {"root": root, "key-a": key, "policy-key": policy_key}

    monkeypatch.setattr(validator, "_current_anchors", current)
    with pytest.raises(TrustContractError):
        await validator._validate_policy_anchors(
            {**system_policy, "signer_anchor_id": "missing"}, "SYSTEM"
        )

    tenant_policy = {**_policy("TENANT", "tenant-a"), "allowed_anchor_ids": ["key-a"]}
    with pytest.raises(TrustContractError):
        await validator._validate_policy_anchors(
            {**tenant_policy, "signer_anchor_id": "root"}, "tenant-a"
        )
    await validator._validate_policy_anchors(tenant_policy, "tenant-a")

    with pytest.raises(TrustContractError):
        await validator._validate_policy_anchors(
            {**system_policy, "allowed_anchor_ids": ["missing"]}, "SYSTEM"
        )

    validator.session = cast(AsyncSession, ScalarSession(1))
    with pytest.raises(TrustContractError):
        await validator._validate_policy_anchors(system_policy, "SYSTEM")

    version_three = {
        **system_policy,
        "policy_version": 3,
        "supersedes_revision": 2,
    }
    with pytest.raises(TrustContractError):
        await validator._validate_policy_anchors(version_three, "SYSTEM")

    version_two = {
        **system_policy,
        "policy_version": 2,
        "supersedes_revision": 1,
    }
    await validator._validate_policy_anchors(version_two, "SYSTEM")


@pytest.mark.asyncio
async def test_revocation_subject_validation_is_kind_exact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = RegistryValidator(cast(AsyncSession, ScalarSession(None)))
    root = _anchor("root", "sha256:" + "0" * 64, parent=None)
    key = _anchor("key-a", "sha256:" + "2" * 64, parent="root")

    async def current():
        return {"root": root, "key-a": key}

    monkeypatch.setattr(validator, "_current_anchors", current)
    await validator._validate_revocation_subject(
        _revocation(
            "ARTIFACT", "plugin-a", plugin_id="plugin-a", artifact_digest="sha256:" + "a" * 64
        ),
        "SYSTEM",
    )
    await validator._validate_revocation_subject(
        _revocation(
            "SIGNING_KEY",
            "key-a",
            anchor_fingerprint="sha256:" + "2" * 64,
        ),
        "SYSTEM",
    )
    invalid = _revocation(
        "SIGNING_KEY",
        "key-a",
        anchor_fingerprint="sha256:" + "f" * 64,
    )
    with pytest.raises(TrustContractError):
        await validator._validate_revocation_subject(invalid, "SYSTEM")
