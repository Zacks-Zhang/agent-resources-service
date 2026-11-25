from __future__ import annotations

from datetime import UTC, datetime

from ._validation import aware_utc, sha256_digest
from .errors import IdentityVerificationError, VerificationReason
from .models import ActorVerificationEvidence, CallerActorClaims


def utc_now(value: datetime | None) -> datetime:
    selected = datetime.now(UTC) if value is None else value
    try:
        return aware_utc(selected, "now")
    except ValueError as error:
        raise IdentityVerificationError(VerificationReason.TIME_INVALID) from error


def claim_expires_at(claims: CallerActorClaims) -> datetime:
    try:
        return datetime.fromtimestamp(claims.expires_at, UTC)
    except (OverflowError, OSError, ValueError) as error:
        raise IdentityVerificationError(VerificationReason.TIME_INVALID) from error


def evidence(
    claims: CallerActorClaims | None,
    now: datetime,
    library_version: str | None,
    instance_id: str | None,
    request_id: str,
) -> ActorVerificationEvidence:
    return ActorVerificationEvidence(
        verified_at=now,
        observed_at=now,
        assertion_jti_digest=(
            sha256_digest(claims.jti, "assertion-jti/v1") if claims is not None else None
        ),
        access_token_jti_digest=None,
        introspection_observed_at=None,
        introspection_fingerprint=None,
        verification_library_version=library_version,
        instance_id=instance_id,
        request_id=request_id,
    )
