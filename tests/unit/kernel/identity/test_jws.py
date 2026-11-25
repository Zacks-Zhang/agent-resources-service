import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from joserfc import jwk, jws

from ars.kernel.identity import (
    FactState,
    IdentityVerificationError,
    SessionMode,
    SigningKeyFact,
    preflight_compact,
)
from ars.kernel.identity.jws import (
    _strict_header,
    _strict_json,
    key_fingerprint,
    validate_compact_signature,
)

NOW = datetime(2026, 11, 25, 3, 0, tzinfo=UTC)


def _fact(key: jwk.OKPKey) -> SigningKeyFact:
    material = key.as_dict(private=False)
    public = {"crv": material["crv"], "kty": material["kty"], "x": material["x"]}
    return SigningKeyFact(
        "tenant-a",
        "caller-a",
        "issuer-a",
        "key-1",
        json.dumps(public),
        "EdDSA",
        ("client-a",),
        ("audience-a",),
        ("workspace-a",),
        ("idp-a",),
        ("agent-a",),
        ("scope-a",),
        (),
        SessionMode.SERVER_MANAGED,
        FactState.ACTIVE,
        NOW,
        None,
        0,
    )


@pytest.mark.parametrize("value", [b"null", b"NaN", b'{"a":1,"a":2}'])
def test_strict_json_rejects_non_object_constant_and_duplicate(value: bytes) -> None:
    with pytest.raises(IdentityVerificationError):
        _strict_json(value)


def test_strict_header_and_empty_preflight_fail_closed() -> None:
    with pytest.raises(IdentityVerificationError):
        _strict_header(b"!")
    with pytest.raises(IdentityVerificationError):
        preflight_compact("")


@pytest.mark.parametrize(
    "public_key",
    [
        "not-json",
        json.dumps({"kty": "OKP", "crv": "Ed25519", "x": "AA", "d": "secret"}),
        json.dumps({"kty": "RSA", "crv": "Ed25519", "x": "AA"}),
    ],
)
def test_public_key_shape_is_strict(public_key: str) -> None:
    fact = replace(_fact(jwk.generate_key("OKP", "Ed25519")), public_key=public_key)
    with pytest.raises(IdentityVerificationError):
        key_fingerprint(fact)


def test_signature_reparse_failure_is_stable() -> None:
    key = jwk.generate_key("OKP", "Ed25519", {"kid": "key-1"})
    fact = _fact(key)
    token = jws.serialize_compact(
        {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}, "{}", key, algorithms={"EdDSA"}
    )
    envelope = preflight_compact(token)
    with pytest.raises(IdentityVerificationError):
        validate_compact_signature("\u6f22", envelope, fact, NOW)
