import json

import pytest
from identity_security_support import NOW, FactSource, caller, claims, sign_claims, signing_key
from joserfc import jwk, jws
from joserfc.registry import HeaderParameter

from ars.kernel.identity import CallerActorVerifier, IdentityVerificationError, preflight_compact

PAYLOAD = json.dumps(claims(), separators=(",", ":"), sort_keys=True)


@pytest.mark.parametrize("alg", ["none", "HS256"])
def test_non_eddsa_algorithms_are_rejected(alg: str) -> None:
    header = {"alg": alg, "kid": "key-1", "typ": "JWT"}
    if alg == "none":
        token = jws.serialize_compact(header, PAYLOAD, None, algorithms={"none"})
    else:
        secret = jwk.OctKey.generate_key(256, private=True)
        token = jws.serialize_compact(header, PAYLOAD, secret, algorithms={"HS256"})
    with pytest.raises(IdentityVerificationError):
        preflight_compact(token)


def test_rs256_is_rejected() -> None:
    key = jwk.RSAKey.generate_key(2048, private=True)
    token = jws.serialize_compact(
        {"alg": "RS256", "kid": "key-1", "typ": "JWT"},
        PAYLOAD,
        key,
        algorithms={"RS256"},
    )
    with pytest.raises(IdentityVerificationError):
        preflight_compact(token)


@pytest.mark.parametrize(
    "extra",
    [
        {"jku": "https://attacker.example/jwks"},
        {"x5u": "https://attacker.example/cert"},
        {"x5c": ["Y2VydA"]},
        {"jwk": {"kty": "OKP", "crv": "Ed25519", "x": "AA"}},
        {"crit": ["cty"], "cty": "JWT"},
        {"b64": False, "crit": ["b64"]},
    ],
)
def test_remote_and_critical_headers_are_rejected(extra: dict[str, object]) -> None:
    key = signing_key()
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT", **extra}
    token = jws.serialize_compact(header, PAYLOAD, key, algorithms={"EdDSA"})
    with pytest.raises(IdentityVerificationError):
        preflight_compact(token)


def test_unknown_header_is_rejected() -> None:
    key = signing_key()
    registry = jws.JWSRegistry(
        header_registry={"extension": HeaderParameter("extension", "str")},
        algorithms={"EdDSA"},
        strict_check_header=True,
    )
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT", "extension": "x"}
    token = jws.serialize_compact(header, PAYLOAD, key, registry=registry)
    with pytest.raises(IdentityVerificationError):
        preflight_compact(token)


@pytest.mark.asyncio
async def test_duplicate_json_member_is_rejected_after_valid_signature() -> None:
    key = signing_key()
    duplicate = PAYLOAD.replace(
        '"jti":"sentinel-assertion-jti"',
        '"jti":"sentinel-assertion-jti", "jti": "other"',
    )
    assert duplicate != PAYLOAD
    token = jws.serialize_compact(
        {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"},
        duplicate,
        key,
        algorithms={"EdDSA"},
    )
    source = FactSource.valid(key)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.calls == ["key"]


@pytest.mark.asyncio
async def test_tampered_signature_is_rejected() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    token = sign_claims(key)
    replacement = "A" if token[-1] != "A" else "B"
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            token[:-1] + replacement, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "signature_invalid"
    assert source.calls == ["key"]
