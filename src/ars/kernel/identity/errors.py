"""Stable, non-reflective errors for caller identity verification."""

from enum import StrEnum


class VerificationReason(StrEnum):
    """Internal decision reasons kept separate from the public error surface."""

    CALLER_INVALID = "caller_invalid"
    HINT_REJECTED = "hint_rejected"
    ASSERTION_INVALID = "assertion_invalid"
    HEADER_REJECTED = "header_rejected"
    SIGNATURE_INVALID = "signature_invalid"
    CLAIMS_INVALID = "claims_invalid"
    TIME_INVALID = "time_invalid"
    KEY_MISSING = "key_missing"
    KEY_MISMATCH = "key_mismatch"
    KEY_INACTIVE = "key_inactive"
    SESSION_MISSING = "session_missing"
    SESSION_MISMATCH = "session_mismatch"
    SESSION_INACTIVE = "session_inactive"
    DELEGATION_MISSING = "delegation_missing"
    DELEGATION_MISMATCH = "delegation_mismatch"
    DELEGATION_INACTIVE = "delegation_inactive"
    ISSUER_SCOPE_MISSING = "issuer_scope_missing"
    ISSUER_SCOPE_MISMATCH = "issuer_scope_mismatch"
    SCOPE_ESCALATION = "scope_escalation"
    FACT_SOURCE_FAILED = "fact_source_failed"
    CALLER_BINDING_MISMATCH = "caller_binding_mismatch"


class IdentityVerificationError(Exception):
    """A stable authentication failure with a deliberately small public surface."""

    code = "invalid_identity"
    message = "identity verification failed"

    def __init__(self, reason: VerificationReason) -> None:
        self.reason = reason
        super().__init__(self.message)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"
