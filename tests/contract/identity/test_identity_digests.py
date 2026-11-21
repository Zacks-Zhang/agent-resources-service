import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.identity import (
    actor_context_digest,
    actor_verification_evidence_digest,
    effective_authorization_context_digest,
    task_owner_identity_digest,
    validate_assertion_session,
)

ROOT = Path(__file__).parents[3]
GOLDEN = json.loads((ROOT / "contracts/identity/golden/digests.json").read_text(encoding="utf-8"))


def _digest(character: str) -> str:
    return f"sha256:{character * 64}"


def _case(name: str) -> dict[str, Any]:
    return deepcopy(GOLDEN[name])


@pytest.mark.parametrize(
    ("name", "digest_function"),
    [
        ("actor_context", actor_context_digest),
        ("actor_verification_evidence", actor_verification_evidence_digest),
        ("task_owner_identity", task_owner_identity_digest),
    ],
)
def test_independent_digest_golden(name: str, digest_function: Any) -> None:
    case = _case(name)

    assert canonical_bytes(case["input"]).decode() == case["canonical"]
    assert digest_function(case["input"]) == case["digest"]


def test_effective_authorization_context_golden() -> None:
    case = _case("effective_authorization_context")
    value = case["input"]
    canonical_input = {"authorization_context_schema_version": 1, **value}

    assert canonical_bytes(canonical_input).decode() == case["canonical"]
    assert (
        effective_authorization_context_digest(
            value["actor_context"],
            value["credential_generation_digest"],
            introspection_fingerprint=value["introspection_fingerprint"],
        )
        == case["digest"]
    )


def test_object_member_order_does_not_change_actor_digest() -> None:
    actor = _case("actor_context")["input"]
    reordered = dict(reversed(list(actor.items())))
    reordered["session"] = dict(reversed(list(actor["session"].items())))
    reordered["delegation_chain"] = [dict(reversed(list(actor["delegation_chain"][0].items())))]

    assert actor_context_digest(reordered) == actor_context_digest(actor)


def test_delegation_order_is_semantically_significant() -> None:
    actor = _case("actor_context")["input"]
    second = {**actor["delegation_chain"][0], "grant_ref": "grant-2"}
    actor["delegation_chain"].append(second)
    reordered = deepcopy(actor)
    reordered["delegation_chain"].reverse()

    assert actor_context_digest(reordered) != actor_context_digest(actor)


def test_omission_and_explicit_null_have_distinct_digests() -> None:
    omitted = _case("actor_context")["input"]
    del omitted["session"]
    explicit_null = deepcopy(omitted)
    explicit_null["session"] = None

    assert actor_context_digest(omitted) != actor_context_digest(explicit_null)


def test_verification_time_and_raw_identifiers_do_not_enter_actor_digest() -> None:
    actor = _case("actor_context")["input"]
    with_evidence = {
        **actor,
        "verified_at": "2026-11-22T00:00:00Z",
        "observed_at": "2026-11-22T00:00:01Z",
        "assertion_jti": "raw-assertion-id",
        "access_token_jti": "raw-token-id",
    }

    assert actor_context_digest(with_evidence) == actor_context_digest(actor)


def test_key_rotation_changes_actor_and_evidence_but_not_owner() -> None:
    actor = _case("actor_context")["input"]
    rotated = deepcopy(actor)
    rotated["assertion_key_id"] = "key-2"
    rotated["assertion_key_fingerprint"] = _digest("9")
    owner = _case("task_owner_identity")["input"]
    owner_with_rotation_evidence = {
        **owner,
        "assertion_key_id": "key-2",
        "assertion_jti": "new-jti",
        "iat": 2,
        "exp": 3,
    }
    evidence = _case("actor_verification_evidence")["input"]
    rotated_evidence = {**evidence, "assertion_jti_digest": _digest("8")}

    assert actor_context_digest(rotated) != actor_context_digest(actor)
    assert actor_verification_evidence_digest(rotated_evidence) != (
        actor_verification_evidence_digest(evidence)
    )
    assert task_owner_identity_digest(owner_with_rotation_evidence) == (
        task_owner_identity_digest(owner)
    )


def test_new_credential_generation_changes_authz_but_not_stable_owner() -> None:
    case = _case("effective_authorization_context")["input"]
    owner = _case("task_owner_identity")["input"]
    original = effective_authorization_context_digest(
        case["actor_context"], case["credential_generation_digest"]
    )
    refreshed = effective_authorization_context_digest(case["actor_context"], _digest("2"))

    assert refreshed != original
    assert actor_context_digest(case["actor_context"]) == _case("actor_context")["digest"]
    assert task_owner_identity_digest(owner) == _case("task_owner_identity")["digest"]


def test_session_epoch_is_part_of_stable_actor_and_owner() -> None:
    actor = _case("actor_context")["input"]
    owner = _case("task_owner_identity")["input"]
    actor["session"]["epoch"] = "8"
    owner["session"]["epoch"] = "8"

    assert actor_context_digest(actor) != _case("actor_context")["digest"]
    assert task_owner_identity_digest(owner) != _case("task_owner_identity")["digest"]


def _session() -> dict[str, str]:
    return {"issuer": "https://issuer.example", "id": "session-1", "epoch": "7"}


def test_caller_asserted_session_requires_allowed_issuer() -> None:
    assertion = {"session": _session()}
    key = {
        "session_mode": "CALLER_ASSERTED",
        "allowed_session_issuers": ["https://issuer.example"],
    }

    validate_assertion_session(assertion, key)
    with pytest.raises(ValueError, match="requires an assertion session"):
        validate_assertion_session({}, key)
    with pytest.raises(ValueError, match="issuer is not allowed"):
        validate_assertion_session(
            assertion,
            {**key, "allowed_session_issuers": ["https://other.example"]},
        )


def test_server_managed_session_uses_server_record() -> None:
    key = {"session_mode": "SERVER_MANAGED", "allowed_session_issuers": []}

    validate_assertion_session({}, key, server_session=_session())
    validate_assertion_session({"session": _session()}, key, server_session=_session())
    with pytest.raises(ValueError, match="requires a server session"):
        validate_assertion_session({}, key)
    with pytest.raises(ValueError, match="does not match"):
        validate_assertion_session(
            {"session": {**_session(), "epoch": "8"}},
            key,
            server_session=_session(),
        )


def test_unknown_session_mode_fails_closed() -> None:
    with pytest.raises(ValueError, match="unsupported session_mode"):
        validate_assertion_session({}, {"session_mode": "UNKNOWN"})
