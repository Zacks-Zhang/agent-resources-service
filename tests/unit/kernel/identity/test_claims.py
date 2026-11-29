from copy import deepcopy

import pytest

from ars.kernel.identity import IdentityVerificationError, claims_from_mapping

NOW = 1_763_700_000


def _claims() -> dict[str, object]:
    return {
        "iss": "https://issuer.example",
        "aud": "ars://resource",
        "sub": "actor-a",
        "caller_id": "caller-a",
        "tenant_id": "tenant-a",
        "workspace_scope": ["workspace-a"],
        "end_user": {"issuer": "https://idp.example", "subject": "user-a"},
        "agent": {"issuer": "https://issuer.example", "id": "agent-a"},
        "session": None,
        "delegation_chain": [],
        "scope": ["tasks:read"],
        "iat": NOW,
        "nbf": NOW,
        "exp": NOW + 300,
        "jti": "secret-jti",
    }


def test_claims_parser_is_closed_and_hides_raw_jti_from_repr() -> None:
    parsed = claims_from_mapping(_claims())
    assert str(parsed.session) == "None"
    assert "secret-jti" not in repr(parsed)
    extra = _claims()
    extra["admin"] = True
    with pytest.raises(IdentityVerificationError):
        claims_from_mapping(extra)


def test_claims_parser_rejects_boolean_numeric_date() -> None:
    value = _claims()
    value["exp"] = True
    with pytest.raises(IdentityVerificationError):
        claims_from_mapping(value)


def test_session_omission_and_explicit_null_are_schema_compatible() -> None:
    omitted = deepcopy(_claims())
    omitted.pop("session")
    assert claims_from_mapping(omitted).session is None
    assert claims_from_mapping(_claims()).session is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("end_user", []),
        ("agent", {"issuer": "i", "id": "a", "extra": True}),
        ("workspace_scope", "workspace-a"),
        ("scope", ["tasks:read", "tasks:read"]),
        ("delegation_chain", {}),
        ("session", {"issuer": "i"}),
    ],
)
def test_nested_claim_shapes_are_closed(field: str, value: object) -> None:
    claims = _claims()
    claims[field] = value
    with pytest.raises(IdentityVerificationError):
        claims_from_mapping(claims)


def test_invalid_delegation_timestamp_is_rejected() -> None:
    claims = _claims()
    claims["delegation_chain"] = [
        {
            "grant_ref": "grant-a",
            "issuer": "issuer-a",
            "subject": "actor-a",
            "audience": "ars://resource",
            "scope_digest": "sha256:" + "a" * 64,
            "expires_at": "invalid",
        }
    ]
    with pytest.raises(IdentityVerificationError):
        claims_from_mapping(claims)


def test_non_string_scalar_claim_is_rejected() -> None:
    value = _claims()
    value["iss"] = 7
    with pytest.raises(IdentityVerificationError):
        claims_from_mapping(value)
