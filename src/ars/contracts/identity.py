"""Stable identity preimages and domain-separated SHA-256 digests."""

from collections.abc import Mapping
from hashlib import sha256
from typing import cast

from ars.contracts.canonicalization import canonical_bytes

_DELEGATION_FIELDS = (
    "grant_ref",
    "issuer",
    "subject",
    "audience",
    "scope_digest",
    "expires_at",
)
_END_USER_FIELDS = ("issuer", "subject")
_AGENT_FIELDS = ("issuer", "id")
_SESSION_FIELDS = ("issuer", "id", "epoch")
_ACTOR_FIELDS = (
    "actor_context_schema_version",
    "source",
    "actor_issuer",
    "actor_subject",
    "authenticated_client_id",
    "end_user",
    "agent",
    "session",
    "delegation_chain",
    "assertion_audience",
    "assertion_key_id",
    "assertion_key_fingerprint",
    "assertion_scope_digest",
    "actor_context_not_after",
)
_EVIDENCE_FIELDS = (
    "evidence_schema_version",
    "verified_at",
    "observed_at",
    "assertion_jti_digest",
    "access_token_jti_digest",
    "introspection_observed_at",
    "introspection_fingerprint",
    "verification_library_version",
    "instance_id",
    "request_id",
)
_OWNER_FIELDS = (
    "tenant_id",
    "caller_id",
    "workspace_id",
    "domain",
    "actor_source",
    "actor_issuer",
    "actor_subject",
    "authenticated_client_id",
    "end_user",
    "agent",
    "session",
    "delegation_chain",
    "effective_scope_digest",
    "provider_config_id",
    "provider_revision",
)


def _project(value: Mapping[str, object], fields: tuple[str, ...]) -> dict[str, object]:
    """Keep only contract fields while preserving omission versus explicit null."""
    return {name: value[name] for name in fields if name in value}


def _identity_preimage(value: Mapping[str, object], fields: tuple[str, ...]) -> dict[str, object]:
    projected = _project(value, fields)
    nested_fields = {
        "end_user": _END_USER_FIELDS,
        "agent": _AGENT_FIELDS,
        "session": _SESSION_FIELDS,
    }
    for name, nested in nested_fields.items():
        item = projected.get(name)
        if isinstance(item, Mapping):
            projected[name] = _project(item, nested)
    chain = cast(list[object], projected["delegation_chain"])
    projected["delegation_chain"] = [
        _project(cast(Mapping[str, object], item), _DELEGATION_FIELDS) for item in chain
    ]
    return projected


def _digest(domain_separator: str, preimage: object) -> str:
    digest_input = domain_separator.encode("ascii") + canonical_bytes(preimage)
    return f"sha256:{sha256(digest_input).hexdigest()}"


def actor_context_digest(context: Mapping[str, object]) -> str:
    """Digest only stable ActorContext fields, excluding verification-time evidence."""
    return _digest("actor-context/v1", _identity_preimage(context, _ACTOR_FIELDS))


def actor_verification_evidence_digest(evidence: Mapping[str, object]) -> str:
    """Digest the explicitly serializable, non-secret evidence field set."""
    return _digest(
        "actor-verification-evidence/v1",
        _project(evidence, _EVIDENCE_FIELDS),
    )


def task_owner_identity_digest(owner: Mapping[str, object]) -> str:
    """Digest stable task ownership, retaining session epoch and delegation order."""
    return _digest("task-owner-identity/v1", _identity_preimage(owner, _OWNER_FIELDS))


def effective_authorization_context_digest(
    actor_context: Mapping[str, object],
    credential_generation_digest: str,
    *,
    introspection_fingerprint: str | None = None,
) -> str:
    """Digest request admission context without accepting raw token identifiers."""
    preimage = {
        "authorization_context_schema_version": 1,
        "actor_context": _identity_preimage(actor_context, _ACTOR_FIELDS),
        "credential_generation_digest": credential_generation_digest,
        "introspection_fingerprint": introspection_fingerprint,
    }
    return _digest("effective-authorization-context/v1", preimage)


def validate_assertion_session(
    assertion: Mapping[str, object],
    signing_key: Mapping[str, object],
    *,
    server_session: Mapping[str, object] | None = None,
) -> None:
    """Enforce the session-mode relation that a single-object schema cannot express."""
    mode = signing_key.get("session_mode")
    assertion_session = assertion.get("session")
    if mode == "CALLER_ASSERTED":
        if not isinstance(assertion_session, Mapping):
            raise ValueError("CALLER_ASSERTED requires an assertion session")
        allowed_issuers = signing_key.get("allowed_session_issuers")
        if not isinstance(allowed_issuers, list) or (
            assertion_session.get("issuer") not in allowed_issuers
        ):
            raise ValueError("assertion session issuer is not allowed")
        return
    if mode != "SERVER_MANAGED":
        raise ValueError("unsupported session_mode")
    if not isinstance(server_session, Mapping):
        raise ValueError("SERVER_MANAGED requires a server session")
    if assertion_session is not None and assertion_session != server_session:
        raise ValueError("assertion session does not match the server session")
