"""Strict parsing for signature-verified CallerActorAssertion claims."""

from collections.abc import Mapping

from ._validation import (
    mapping_value,
    nonempty,
    parse_timestamp,
    safe_integer,
    string_tuple,
)
from .errors import IdentityVerificationError, VerificationReason
from .primitives import Agent, CallerActorClaims, DelegationEntry, EndUser, SessionIdentity

_CLAIM_NAMES = {
    "iss",
    "aud",
    "sub",
    "caller_id",
    "tenant_id",
    "workspace_scope",
    "end_user",
    "agent",
    "session",
    "delegation_chain",
    "scope",
    "iat",
    "nbf",
    "exp",
    "jti",
}
_REQUIRED_CLAIMS = _CLAIM_NAMES - {"session"}
_END_USER_NAMES = {"issuer", "subject"}
_AGENT_NAMES = {"issuer", "id"}
_SESSION_NAMES = {"issuer", "id", "epoch"}
_DELEGATION_NAMES = {"grant_ref", "issuer", "subject", "audience", "scope_digest", "expires_at"}


def _closed(value: object, names: set[str], reason: VerificationReason) -> dict[str, object]:
    try:
        item = mapping_value(value, "object")
    except ValueError:
        raise IdentityVerificationError(reason) from None
    if set(item) != names:
        raise IdentityVerificationError(reason)
    return item


def _string(value: object, reason: VerificationReason) -> str:
    try:
        if not isinstance(value, str):
            raise ValueError("string required")
        return nonempty(value, "claim")
    except ValueError:
        raise IdentityVerificationError(reason) from None


def _strings(value: object, reason: VerificationReason) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise IdentityVerificationError(reason)
    try:
        return string_tuple((_string(item, reason) for item in value), "claim")
    except ValueError:
        raise IdentityVerificationError(reason) from None


def _end_user(value: object) -> EndUser:
    item = _closed(value, _END_USER_NAMES, VerificationReason.CLAIMS_INVALID)
    return EndUser(
        issuer=_string(item["issuer"], VerificationReason.CLAIMS_INVALID),
        subject=_string(item["subject"], VerificationReason.CLAIMS_INVALID),
    )


def _agent(value: object) -> Agent:
    item = _closed(value, _AGENT_NAMES, VerificationReason.CLAIMS_INVALID)
    return Agent(
        issuer=_string(item["issuer"], VerificationReason.CLAIMS_INVALID),
        id=_string(item["id"], VerificationReason.CLAIMS_INVALID),
    )


def _session(value: object) -> SessionIdentity:
    item = _closed(value, _SESSION_NAMES, VerificationReason.CLAIMS_INVALID)
    return SessionIdentity(
        issuer=_string(item["issuer"], VerificationReason.CLAIMS_INVALID),
        id=_string(item["id"], VerificationReason.CLAIMS_INVALID),
        epoch=_string(item["epoch"], VerificationReason.CLAIMS_INVALID),
    )


def _delegation(value: object) -> DelegationEntry:
    item = _closed(value, _DELEGATION_NAMES, VerificationReason.CLAIMS_INVALID)
    try:
        expires_at = parse_timestamp(
            _string(item["expires_at"], VerificationReason.CLAIMS_INVALID),
            "expires_at",
        )
        return DelegationEntry(
            grant_ref=_string(item["grant_ref"], VerificationReason.CLAIMS_INVALID),
            issuer=_string(item["issuer"], VerificationReason.CLAIMS_INVALID),
            subject=_string(item["subject"], VerificationReason.CLAIMS_INVALID),
            audience=_string(item["audience"], VerificationReason.CLAIMS_INVALID),
            scope_digest=_string(item["scope_digest"], VerificationReason.CLAIMS_INVALID),
            expires_at=expires_at,
        )
    except ValueError:
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID) from None


def _claims_from_mapping(value: Mapping[str, object]) -> CallerActorClaims:
    """Interpret a signature-verified JSON member set without accepting extensions."""
    if set(value) - _CLAIM_NAMES or not set(value) >= _REQUIRED_CLAIMS:
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    session_value = value.get("session")
    delegation_value = value["delegation_chain"]
    if not isinstance(delegation_value, list):
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    try:
        issued_at = safe_integer(value["iat"], "iat")
        not_before = safe_integer(value["nbf"], "nbf")
        expires_at = safe_integer(value["exp"], "exp")
        return CallerActorClaims(
            issuer=_string(value["iss"], VerificationReason.CLAIMS_INVALID),
            audience=_string(value["aud"], VerificationReason.CLAIMS_INVALID),
            subject=_string(value["sub"], VerificationReason.CLAIMS_INVALID),
            caller_id=_string(value["caller_id"], VerificationReason.CLAIMS_INVALID),
            tenant_id=_string(value["tenant_id"], VerificationReason.CLAIMS_INVALID),
            workspace_scope=_strings(value["workspace_scope"], VerificationReason.CLAIMS_INVALID),
            end_user=_end_user(value["end_user"]),
            agent=_agent(value["agent"]),
            session=None if session_value is None else _session(session_value),
            delegation_chain=tuple(_delegation(item) for item in delegation_value),
            scope=_strings(value["scope"], VerificationReason.CLAIMS_INVALID),
            issued_at=issued_at,
            not_before=not_before,
            expires_at=expires_at,
            jti=_string(value["jti"], VerificationReason.CLAIMS_INVALID),
        )
    except ValueError:
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID) from None


def claims_from_mapping(value: Mapping[str, object]) -> CallerActorClaims:
    failure: IdentityVerificationError | None = None
    try:
        return _claims_from_mapping(value)
    except (IndexError, KeyError, TypeError, ValueError, RecursionError, IdentityVerificationError):
        failure = IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    assert failure is not None
    raise failure from None
