from __future__ import annotations

from datetime import UTC, datetime

from ._validation import aware_utc, sha256_digest
from .errors import IdentityVerificationError, VerificationReason
from .models import ActorVerificationEvidence, CallerActorClaims


def utc_now(value: datetime | None) -> datetime:
    selected = datetime.now(UTC) if value is None else value
    failure: IdentityVerificationError | None = None
    result: datetime | None = None
    try:
        result = aware_utc(selected, "now")
    except ValueError:
        failure = IdentityVerificationError(VerificationReason.TIME_INVALID)
    if failure is not None:
        raise failure from None
    assert result is not None
    return result


def claim_expires_at(claims: CallerActorClaims) -> datetime:
    failure: IdentityVerificationError | None = None
    result: datetime | None = None
    try:
        result = datetime.fromtimestamp(claims.expires_at, UTC)
    except (OverflowError, OSError, ValueError):
        failure = IdentityVerificationError(VerificationReason.TIME_INVALID)
    if failure is not None:
        raise failure from None
    assert result is not None
    return result


def _evidence_unchecked(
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


def evidence(
    claims: CallerActorClaims | None,
    now: datetime,
    library_version: str | None,
    instance_id: str | None,
    request_id: str,
) -> ActorVerificationEvidence:
    failure: IdentityVerificationError | None = None
    result: ActorVerificationEvidence | None = None
    try:
        result = _evidence_unchecked(claims, now, library_version, instance_id, request_id)
    except (UnicodeEncodeError, ValueError):
        failure = IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    if failure is not None:
        raise failure from None
    assert result is not None
    return result
