"""Caller identity and primary fact verification kernel."""

from .assertion import CallerActorVerifier, claims_from_mapping
from .errors import IdentityVerificationError, VerificationReason
from .facts import (
    DelegationFact,
    FactState,
    IdentityFactSource,
    IssuerScopeFact,
    SessionFact,
    SessionMode,
    SigningKeyFact,
)
from .jws import (
    CompactEnvelope,
    decode_compact_payload,
    key_fingerprint,
    preflight_compact,
    public_key_fingerprint,
)
from .models import (
    HINT_OMITTED,
    ActorContext,
    ActorHints,
    ActorSource,
    ActorVerificationEvidence,
    Agent,
    AuthenticatedCaller,
    CallerActorClaims,
    DelegationEntry,
    EndUser,
    OmittedHint,
    SessionIdentity,
    TaskOwnerIdentity,
    VerifiedActor,
)

__all__ = [
    "HINT_OMITTED",
    "ActorContext",
    "ActorHints",
    "ActorSource",
    "ActorVerificationEvidence",
    "Agent",
    "AuthenticatedCaller",
    "CallerActorClaims",
    "CallerActorVerifier",
    "CompactEnvelope",
    "DelegationEntry",
    "DelegationFact",
    "EndUser",
    "FactState",
    "IdentityFactSource",
    "IdentityVerificationError",
    "IssuerScopeFact",
    "OmittedHint",
    "SessionFact",
    "SessionIdentity",
    "SessionMode",
    "SigningKeyFact",
    "TaskOwnerIdentity",
    "VerificationReason",
    "VerifiedActor",
    "claims_from_mapping",
    "decode_compact_payload",
    "key_fingerprint",
    "preflight_compact",
    "public_key_fingerprint",
]
