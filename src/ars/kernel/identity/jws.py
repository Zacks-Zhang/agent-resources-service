"""JWS compact parsing and EdDSA verification delegated to joserfc."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from joserfc import jwk, jws
from joserfc.errors import JoseError
from joserfc.util import urlsafe_b64decode

from .errors import IdentityVerificationError, VerificationReason
from .facts import SigningKeyFact, lifecycle_is_usable

_REGISTRY = jws.JWSRegistry(algorithms={"EdDSA"}, strict_check_header=True)
_HEADER_MEMBERS = {"alg", "kid", "typ"}
_TOKEN_TYPE = "JWT"


@dataclass(frozen=True, slots=True)
class CompactEnvelope:
    header: Mapping[str, str]
    claims: Mapping[str, object]


def _pairs_no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _reject_constant(_: str) -> object:
    raise ValueError("non-finite JSON number")


def _strict_json(value: bytes) -> dict[str, object]:
    try:
        parsed = json.loads(
            value,
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID) from error
    if not isinstance(parsed, dict) or any(not isinstance(key, str) for key in parsed):
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    return parsed


def _strict_header(value: bytes) -> dict[str, object]:
    try:
        decoded = urlsafe_b64decode(value)
        return _strict_json(decoded)
    except (TypeError, ValueError, IdentityVerificationError) as error:
        raise IdentityVerificationError(VerificationReason.HEADER_REJECTED) from error


def preflight_compact(assertion: str) -> CompactEnvelope:
    """Parse only; no claim from the envelope is trusted before signature validation."""
    if not isinstance(assertion, str) or not assertion:
        raise IdentityVerificationError(VerificationReason.ASSERTION_INVALID)
    try:
        compact = jws.extract_compact(assertion.encode("ascii"), registry=_REGISTRY)
        raw_header = _strict_header(compact.segments["header"])
        claims = _strict_json(compact.payload)
    except (
        UnicodeEncodeError,
        JoseError,
        KeyError,
        TypeError,
        ValueError,
        IdentityVerificationError,
    ) as error:
        raise IdentityVerificationError(VerificationReason.ASSERTION_INVALID) from error

    if set(raw_header) != _HEADER_MEMBERS:
        raise IdentityVerificationError(VerificationReason.HEADER_REJECTED)
    if (
        raw_header.get("alg") != "EdDSA"
        or raw_header.get("typ") != _TOKEN_TYPE
        or not isinstance(raw_header.get("kid"), str)
        or not raw_header["kid"]
    ):
        raise IdentityVerificationError(VerificationReason.HEADER_REJECTED)
    header = {name: str(raw_header[name]) for name in _HEADER_MEMBERS}
    return CompactEnvelope(header=header, claims=claims)


def _public_key_value(public_key: str) -> jwk.Key:
    try:
        value: Any = json.loads(public_key, object_pairs_hook=_pairs_no_duplicates)
        if (
            not isinstance(value, dict)
            or set(value) != {"crv", "kty", "x"}
            or value.get("kty") != "OKP"
            or value.get("crv") != "Ed25519"
        ):
            raise ValueError("public key is not Ed25519")
        key = jwk.import_key(value, "OKP")
    except (json.JSONDecodeError, TypeError, ValueError, JoseError) as error:
        raise IdentityVerificationError(VerificationReason.KEY_MISMATCH) from error
    return key


def _public_key(fact: SigningKeyFact) -> jwk.Key:
    return _public_key_value(fact.public_key)


def public_key_fingerprint(public_key: str) -> str:
    key = _public_key_value(public_key)
    thumbprint = jwk.thumbprint(key.as_dict(private=False))
    return f"sha256:{urlsafe_b64decode(thumbprint.encode('ascii')).hex()}"


def key_fingerprint(fact: SigningKeyFact) -> str:
    return public_key_fingerprint(fact.public_key)


def validate_compact_signature(
    assertion: str,
    envelope: CompactEnvelope,
    fact: SigningKeyFact,
    now: datetime,
) -> None:
    if not lifecycle_is_usable(fact.state, fact.not_before, fact.not_after, now) or not fact.usable:
        raise IdentityVerificationError(VerificationReason.KEY_INACTIVE)
    if fact.alg != "EdDSA" or envelope.header["alg"] != fact.alg:
        raise IdentityVerificationError(VerificationReason.KEY_MISMATCH)
    if envelope.header["kid"] != fact.key_id:
        raise IdentityVerificationError(VerificationReason.KEY_MISMATCH)
    public_key = _public_key(fact)
    try:
        compact = jws.extract_compact(assertion.encode("ascii"), registry=_REGISTRY)
        valid = jws.validate_compact(compact, public_key, registry=_REGISTRY)
    except (UnicodeEncodeError, JoseError, TypeError, ValueError) as error:
        raise IdentityVerificationError(VerificationReason.SIGNATURE_INVALID) from error
    if not valid:
        raise IdentityVerificationError(VerificationReason.SIGNATURE_INVALID)
