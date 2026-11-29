from datetime import UTC, datetime, timedelta

import pytest

from ars.contracts.identity import actor_context_digest, task_owner_identity_digest
from ars.kernel.identity import (
    HINT_OMITTED,
    ActorContext,
    ActorHints,
    ActorSource,
    ActorVerificationEvidence,
    Agent,
    AuthenticatedCaller,
    EndUser,
    SessionIdentity,
    VerifiedActor,
)

NOW = datetime(2026, 11, 25, 3, 0, tzinfo=UTC)
DIGEST = "sha256:" + "1" * 64


def _context() -> ActorContext:
    return ActorContext(
        source=ActorSource.CALLER_ASSERTION,
        actor_issuer="https://issuer.example",
        actor_subject="actor-a",
        authenticated_client_id="client-a",
        end_user=EndUser("https://idp.example", "user-a"),
        agent=Agent("https://issuer.example", "agent-a"),
        session=SessionIdentity("https://issuer.example", "session-a", "7"),
        delegation_chain=(),
        assertion_audience="ars://resource",
        assertion_key_id="key-1",
        assertion_key_fingerprint=DIGEST,
        assertion_scope_digest=DIGEST,
        actor_context_not_after=NOW + timedelta(minutes=5),
    )


def test_context_mapping_uses_frozen_contract_projection() -> None:
    context = _context()
    assert context["source"] == "CALLER_ASSERTION"
    assert list(context) == list(context.to_mapping())
    assert actor_context_digest(context) == actor_context_digest(context.to_mapping())


def test_authenticated_caller_is_normalized_and_hints_preserve_omission() -> None:
    caller = AuthenticatedCaller(
        "tenant-a",
        "caller-a",
        "client-a",
        ("tasks:read", "tasks:write"),
        DIGEST,
        NOW + timedelta(hours=1),
    )
    assert caller.scopes == ("tasks:read", "tasks:write")
    assert ActorHints().end_user is HINT_OMITTED
    assert ActorHints(end_user=None).end_user is None
    assert ActorHints(end_user=None).has_explicit_value is True


@pytest.mark.parametrize("field", ["tenant_id", "caller_id", "client_id"])
def test_authenticated_caller_rejects_blank_identity(field: str) -> None:
    values = {"tenant_id": "tenant-a", "caller_id": "caller-a", "client_id": "client-a"}
    values[field] = " "
    with pytest.raises(ValueError):
        AuthenticatedCaller(
            **values,
            scopes=(),
            credential_generation_digest=DIGEST,
            not_after=NOW,
        )


def test_verified_actor_owner_uses_contract_digest_and_session_epoch() -> None:
    caller = AuthenticatedCaller(
        "tenant-a",
        "caller-a",
        "client-a",
        ("tasks:read",),
        DIGEST,
        NOW + timedelta(hours=1),
    )
    evidence = ActorVerificationEvidence(
        NOW,
        NOW,
        None,
        None,
        None,
        None,
        "1.8.0",
        "api-a",
        "request-a",
    )
    actor = VerifiedActor(caller, "workspace-a", _context(), evidence, ("tasks:read",))
    owner = actor.owner_for("mcp", "provider-a", "revision-7")
    assert owner.session == SessionIdentity("https://issuer.example", "session-a", "7")
    assert actor.owner_digest(**owner) == task_owner_identity_digest(owner)


def test_evidence_owner_and_authorization_mapping_interfaces() -> None:
    caller = AuthenticatedCaller(
        "tenant-a", "caller-a", "client-a", ("tasks:read",), DIGEST, NOW + timedelta(hours=1)
    )
    evidence = ActorVerificationEvidence(
        NOW, NOW, None, None, None, None, "1.8.0", "api-a", "request-a"
    )
    actor = VerifiedActor(caller, "workspace-a", _context(), evidence, ("tasks:read",))
    owner = actor.owner_for("mcp", "provider-a", "revision-7")
    assert list(evidence) == list(evidence.to_mapping())
    assert len(evidence) == len(evidence.to_mapping())
    assert list(owner) == list(owner.to_mapping())
    assert len(owner) == len(owner.to_mapping())
    assert actor.authorization_context_digest.startswith("sha256:")
