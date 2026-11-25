import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.identity import (
    DelegationEntry,
    DelegationFact,
    FactState,
    IssuerScopeFact,
    SessionFact,
    SessionIdentity,
)

NOW = datetime(2026, 11, 25, 3, 0, tzinfo=UTC)
SCOPES = ("tasks:write", "tasks:read")
DIGEST = (
    "sha256:"
    + hashlib.sha256(
        b"effective-scope-set/v1" + canonical_bytes(["tasks:read", "tasks:write"])
    ).hexdigest()
)


def _issuer(scope_digest: str = DIGEST) -> IssuerScopeFact:
    return IssuerScopeFact(
        "tenant-a",
        "caller-a",
        "https://issuer.example",
        SCOPES,
        scope_digest,
        FactState.ACTIVE,
        1,
        NOW,
        None,
    )


def test_primary_fact_accepts_reordered_canonical_scope_set() -> None:
    assert _issuer().scope_digest == DIGEST


def test_primary_fact_rejects_stored_scope_digest_mismatch() -> None:
    with pytest.raises(ValueError, match="scope_digest"):
        _issuer("sha256:" + "f" * 64)


def test_delegation_fact_matches_all_stable_assertion_fields() -> None:
    entry = DelegationEntry(
        "grant-a",
        "https://issuer.example",
        "actor-a",
        "ars://resource",
        DIGEST,
        NOW + timedelta(minutes=30),
    )
    fact = DelegationFact(
        "tenant-a",
        "caller-a",
        "client-a",
        entry.grant_ref,
        entry.issuer,
        entry.subject,
        entry.audience,
        entry.scope_digest,
        SCOPES,
        entry.expires_at,
        "delegation-key-a",
        1,
        FactState.ACTIVE,
        NOW - timedelta(hours=1),
        NOW + timedelta(hours=1),
        FactState.ACTIVE,
        1,
    )
    other = DelegationEntry(
        entry.grant_ref,
        entry.issuer,
        "other",
        entry.audience,
        entry.scope_digest,
        entry.expires_at,
    )
    assert fact.matches(entry)
    assert not fact.matches(other)


def test_session_fact_exposes_exact_identity_without_expiry() -> None:
    session = SessionIdentity("https://issuer.example", "session-a", "7")
    fact = SessionFact("tenant-a", "caller-a", "client-a", session, FactState.ACTIVE, 1, NOW, None)
    assert fact.identity == session


def test_delegation_fact_rejects_recomputed_digest_mismatch() -> None:
    with pytest.raises(ValueError, match="scope_digest"):
        DelegationFact(
            "tenant-a",
            "caller-a",
            "client-a",
            "grant-a",
            "https://issuer.example",
            "actor-a",
            "ars://resource",
            "sha256:" + "f" * 64,
            SCOPES,
            NOW,
            "delegation-key-a",
            1,
            FactState.ACTIVE,
            NOW - timedelta(hours=1),
            NOW + timedelta(hours=1),
            FactState.ACTIVE,
            1,
        )


def test_delegation_cannot_outlive_verification_key() -> None:
    with pytest.raises(ValueError, match="verification key"):
        DelegationFact(
            "tenant-a",
            "caller-a",
            "client-a",
            "grant-a",
            "issuer-a",
            "actor-a",
            "ars://resource",
            DIGEST,
            SCOPES,
            NOW + timedelta(hours=2),
            "delegation-key-a",
            1,
            FactState.ACTIVE,
            NOW - timedelta(hours=1),
            NOW + timedelta(hours=1),
            FactState.ACTIVE,
            1,
        )
