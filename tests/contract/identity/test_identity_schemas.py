import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from ars.contracts.schema import ContractValidationError, validate_contract

ROOT = Path(__file__).parents[3]
SCHEMAS = ROOT / "contracts/identity"
GOLDEN = json.loads((SCHEMAS / "golden/digests.json").read_text(encoding="utf-8"))


def _schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _valid(name: str, value: Any) -> None:
    validate_contract(value, _schema(name))


def _invalid(name: str, value: Any) -> None:
    with pytest.raises(ContractValidationError):
        _valid(name, value)


def _actor() -> dict[str, Any]:
    return deepcopy(GOLDEN["actor_context"]["input"])


def _owner() -> dict[str, Any]:
    return deepcopy(GOLDEN["task_owner_identity"]["input"])


def _assertion() -> dict[str, Any]:
    actor = _actor()
    return {
        "iss": actor["actor_issuer"],
        "aud": actor["assertion_audience"],
        "sub": actor["actor_subject"],
        "caller_id": "caller-a",
        "tenant_id": "tenant-a",
        "workspace_scope": ["workspace-a"],
        "end_user": actor["end_user"],
        "agent": actor["agent"],
        "session": actor["session"],
        "delegation_chain": actor["delegation_chain"],
        "scope": ["tasks:read", "tasks:write"],
        "iat": 1_763_700_000,
        "nbf": 1_763_700_000,
        "exp": 1_763_700_300,
        "jti": "assertion-1",
    }


def _signing_key() -> dict[str, Any]:
    return {
        "tenant_id": "tenant-a",
        "caller_id": "caller-a",
        "issuer": "https://issuer.example",
        "key_id": "key-1",
        "public_key": "public-key-material",
        "alg": "EdDSA",
        "allowed_client_ids": ["client-a"],
        "allowed_audiences": ["ars://resource"],
        "allowed_workspaces": ["workspace-a"],
        "allowed_end_user_issuers": ["https://idp.example"],
        "allowed_agent_ids": ["agent-1"],
        "allowed_agent_scopes": ["agent-scope"],
        "allowed_session_issuers": ["https://issuer.example"],
        "session_mode": "CALLER_ASSERTED",
        "state": "ACTIVE",
        "not_before": "2026-11-21T00:00:00Z",
        "not_after": None,
        "revocation_revision": 0,
    }


def test_actor_context_and_delegation_entry_are_closed() -> None:
    actor = _actor()
    _valid("actor-context", actor)
    _valid("delegation-entry", actor["delegation_chain"][0])
    _invalid("actor-context", {**actor, "verified_at": "2026-11-21T10:00:00Z"})
    _invalid(
        "delegation-entry",
        {**actor["delegation_chain"][0], "verification_key_id": "key-1"},
    )


def test_actor_source_conditional_requirements() -> None:
    missing_key = _actor()
    del missing_key["assertion_key_id"]
    _invalid("actor-context", missing_key)

    server = {**_actor(), "source": "SERVER_SESSION"}
    del server["assertion_audience"]
    del server["assertion_key_id"]
    del server["assertion_key_fingerprint"]
    del server["assertion_scope_digest"]
    _valid("actor-context", server)
    del server["session"]
    _invalid("actor-context", server)

    delegated = {**_actor(), "source": "ARS_DELEGATION_TOKEN"}
    _valid("actor-context", delegated)
    delegated["end_user"] = None
    _invalid("actor-context", delegated)


def test_caller_only_cannot_claim_subidentity() -> None:
    caller_only = {
        "actor_context_schema_version": 1,
        "source": "CALLER_ONLY",
        "authenticated_client_id": "client-a",
        "delegation_chain": [],
        "actor_context_not_after": None,
        "end_user": None,
        "agent": None,
        "session": None,
    }
    _valid("actor-context", caller_only)
    _invalid("actor-context", {**caller_only, "agent": {"issuer": "i", "id": "a"}})
    _invalid(
        "actor-context",
        {**caller_only, "delegation_chain": _actor()["delegation_chain"]},
    )


def test_assertion_schema_enforces_safe_numeric_dates_and_closed_claims() -> None:
    assertion = _assertion()
    _valid("caller-actor-assertion", assertion)
    _valid("caller-actor-assertion", {**assertion, "exp": 9_007_199_254_740_991})
    _invalid("caller-actor-assertion", {**assertion, "exp": 9_007_199_254_740_992})
    _invalid("caller-actor-assertion", {**assertion, "iat": True})
    _invalid("caller-actor-assertion", {**assertion, "raw_token": "forbidden"})


def test_signing_key_session_mode_and_revocation_conditions() -> None:
    key = _signing_key()
    _valid("caller-actor-signing-key", key)
    _invalid("caller-actor-signing-key", {**key, "allowed_session_issuers": []})

    server = {**key, "session_mode": "SERVER_MANAGED", "allowed_session_issuers": []}
    _valid("caller-actor-signing-key", server)
    _invalid("caller-actor-signing-key", key | {"session_mode": "SERVER_MANAGED"})

    _valid("caller-actor-signing-key", {**key, "state": "REVOKED", "revocation_revision": 1})
    _invalid("caller-actor-signing-key", {**key, "state": "REVOKED"})
    _invalid("caller-actor-signing-key", {**key, "revocation_revision": 1})


def test_owner_excludes_short_term_fields_and_retains_epoch() -> None:
    owner = _owner()
    _valid("task-owner-identity", owner)
    _invalid("task-owner-identity", {**owner, "assertion_jti": "raw-jti"})
    _invalid("task-owner-identity", {**owner, "assertion_key_id": "key-1"})
    _invalid("task-owner-identity", {**owner, "effective_scope_digest": "0" * 64})

    caller_only = {
        **owner,
        "actor_source": "CALLER_ONLY",
        "actor_issuer": None,
        "actor_subject": None,
        "end_user": None,
        "agent": None,
        "session": None,
        "delegation_chain": [],
    }
    _valid("task-owner-identity", caller_only)
    _invalid("task-owner-identity", {**caller_only, "session": owner["session"]})
    _invalid("task-owner-identity", {**owner, "actor_issuer": None})


def test_evidence_uses_only_digest_identifiers_and_utc_rfc3339() -> None:
    evidence = deepcopy(GOLDEN["actor_verification_evidence"]["input"])
    _valid("actor-verification-evidence", evidence)
    _invalid(
        "actor-verification-evidence",
        {**evidence, "assertion_jti_digest": evidence["assertion_jti_digest"].upper()},
    )
    _invalid(
        "actor-verification-evidence",
        {**evidence, "access_token_jti_digest": "f" * 64},
    )
    _invalid(
        "actor-verification-evidence",
        {**evidence, "verified_at": "2026-11-21T10:00:00+08:00"},
    )
    _invalid(
        "actor-verification-evidence",
        {**evidence, "observed_at": "2026-02-30T10:00:00Z"},
    )
    _invalid("actor-verification-evidence", {**evidence, "assertion_jti": "raw-jti"})
