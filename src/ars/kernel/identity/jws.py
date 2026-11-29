"""JWS compact parsing and EdDSA verification delegated to joserfc."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from math import isfinite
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
    issuer: str
    payload: bytes = field(repr=False)


def _pairs_no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _reject_constant(_: str) -> object:
    raise ValueError("non-finite JSON number")


def _finite_float(value: str) -> float:
    parsed = float(value)
    if not isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


def _strict_json(value: bytes) -> dict[str, object]:
    failure: IdentityVerificationError | None = None
    parsed: object = None
    try:
        parsed = json.loads(
            value,
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (IndexError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        failure = IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    if failure is not None:
        raise failure from None
    if not isinstance(parsed, dict) or any(not isinstance(key, str) for key in parsed):
        raise IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    return parsed


def _skip_whitespace(value: str, index: int) -> int:
    while index < len(value) and value[index] in " \t\r\n":
        index += 1
    return index


def _expect(value: str, index: int, expected: str) -> int:
    index = _skip_whitespace(value, index)
    if index >= len(value) or value[index] != expected:
        raise ValueError(f"missing {expected}")
    return index + 1


def _strict_header(value: bytes) -> dict[str, object]:
    try:
        decoded = urlsafe_b64decode(value)
        return _strict_json(decoded)
    except (TypeError, ValueError, IdentityVerificationError):
        raise IdentityVerificationError(VerificationReason.HEADER_REJECTED) from None


def preflight_compact(assertion: str) -> CompactEnvelope:
    """Parse only; no claim from the envelope is trusted before signature validation."""
    if not isinstance(assertion, str) or not assertion:
        raise IdentityVerificationError(VerificationReason.ASSERTION_INVALID)
    try:
        compact = jws.extract_compact(assertion.encode("ascii"), registry=_REGISTRY)
        raw_header = _strict_header(compact.segments["header"])
    except (
        UnicodeEncodeError,
        JoseError,
        KeyError,
        TypeError,
        ValueError,
        IdentityVerificationError,
    ):
        raise IdentityVerificationError(VerificationReason.ASSERTION_INVALID) from None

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
    untrusted_claims = _strict_json(compact.payload)
    del untrusted_claims
    return CompactEnvelope(
        header=header, issuer=_extract_issuer(compact.payload), payload=compact.payload
    )


def _public_key_value(public_key: str) -> jwk.Key:
    try:
        value: Any = json.loads(
            public_key,
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
        if (
            not isinstance(value, dict)
            or set(value) != {"crv", "kty", "x"}
            or value.get("kty") != "OKP"
            or value.get("crv") != "Ed25519"
        ):
            raise ValueError("public key is not Ed25519")
        key = jwk.import_key(value, "OKP")
    except (json.JSONDecodeError, TypeError, ValueError, JoseError):
        raise IdentityVerificationError(VerificationReason.KEY_MISMATCH) from None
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
    except (UnicodeEncodeError, JoseError, TypeError, ValueError, RecursionError):
        raise IdentityVerificationError(VerificationReason.SIGNATURE_INVALID) from None
    if not valid:
        raise IdentityVerificationError(VerificationReason.SIGNATURE_INVALID)


def _extract_issuer(value: bytes) -> str:
    """Extract only the top-level issuer selector without materializing claims."""
    failure: IdentityVerificationError | None = None
    try:
        payload = value.decode("utf-8")
        decoder = json.JSONDecoder(parse_constant=_reject_constant, parse_float=_finite_float)
        index = _skip_whitespace(payload, 0)
        if payload[index] != "{":
            raise ValueError("payload is not an object")
        index = _skip_whitespace(payload, index + 1)
        issuer: str | None = None
        while payload[index] != "}":
            key, index = decoder.raw_decode(payload, _skip_whitespace(payload, index))
            if not isinstance(key, str):
                raise ValueError("member name is not a string")
            index = _expect(payload, index, ":")
            item, index = decoder.raw_decode(payload, _skip_whitespace(payload, index))
            if key == "iss":
                if issuer is not None or not isinstance(item, str) or not item:
                    raise ValueError("issuer selector is not unique")
                issuer = item
            index = _skip_whitespace(payload, index)
            if payload[index] == "}":
                break
            index = _expect(payload, index, ",")
        index = _skip_whitespace(payload, index + 1)
        if index != len(payload) or issuer is None:
            raise ValueError("missing or trailing payload content")
        return issuer
    except (IndexError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        failure = IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
    assert failure is not None
    raise failure from None


def decode_compact_payload(envelope: CompactEnvelope) -> dict[str, object]:
    """Strictly decode full claims only after compact signature validation."""
    return _strict_json(envelope.payload)
