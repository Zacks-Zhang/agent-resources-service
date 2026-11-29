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
    CompactEnvelope,
    _extract_issuer,
    _safe_json_number,
    _strict_header,
    _strict_json,
    decode_compact_payload,
    key_fingerprint,
    validate_compact_signature,
)

NOW = datetime(2026, 11, 25, 3, 0, tzinfo=UTC)
EXPECTED_THOUSAND = 1_000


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
        {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"},
        '{"iss":"issuer-a"}',
        key,
        algorithms={"EdDSA"},
    )
    envelope = preflight_compact(token)
    with pytest.raises(IdentityVerificationError):
        validate_compact_signature("\u6f22", envelope, fact, NOW)


@pytest.mark.parametrize(
    "payload",
    [
        b"[]",
        b"{}",
        b'{"iss":7}',
        b'{"iss":"a","iss":"b"}',
        b'{"iss":"a" "x":"b"}',
    ],
)
def test_targeted_issuer_rejects_invalid_shapes(payload: bytes) -> None:
    with pytest.raises(IdentityVerificationError):
        _extract_issuer(payload)


@pytest.mark.parametrize(
    "payload", [b'{"iss":"a"}x', b"\xff", b'{"iss"}', b'{1:"a"}', b'{"x":NaN,"iss":"a"}']
)
def test_targeted_issuer_rejects_malformed_tokens(payload: bytes) -> None:
    with pytest.raises(IdentityVerificationError):
        _extract_issuer(payload)


def test_targeted_issuer_ignores_nested_decoy() -> None:
    payload = b' { "nested":{"iss":"wrong"}, "iss":"right", "scope":["x"] } '
    assert _extract_issuer(payload) == "right"


def test_full_decode_rejects_duplicate_member() -> None:
    payload = b'{"iss":"issuer-a","scope":["x"],"scope":["y"]}'
    envelope = CompactEnvelope(
        header={"alg": "EdDSA", "kid": "key-1", "typ": "JWT"},
        issuer="issuer-a",
        payload=payload,
        compact=jws.CompactSignature({"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}, payload),
    )
    assert "scope" not in repr(envelope)
    with pytest.raises(IdentityVerificationError):
        decode_compact_payload(envelope)


def test_preflight_rejects_malformed_compact() -> None:
    with pytest.raises(IdentityVerificationError):
        preflight_compact("not-a-compact-jws")


def test_safe_json_number_accepts_lossless_non_negative_integers() -> None:
    assert _safe_json_number("1") == 1
    assert _safe_json_number("1.0") == 1
    assert _safe_json_number("1e3") == EXPECTED_THOUSAND
    assert _safe_json_number("0.0") == 0


@pytest.mark.parametrize(
    "value",
    [
        "1e9999",
        "1e-9999",
        "1.0000000000000000001",
        "1e999999999999999999999999999999",
        "1.5",
        "-1",
        "9007199254740992",
    ],
)
def test_safe_json_number_rejects_lossy_or_unsafe_values(value: str) -> None:
    with pytest.raises(ValueError):
        _safe_json_number(value)


def test_targeted_issuer_rejects_overflow_number() -> None:
    with pytest.raises(IdentityVerificationError):
        _extract_issuer(b'{"iss":"issuer-a","overflow":1e9999}')
