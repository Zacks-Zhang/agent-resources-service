import json

import pytest
from identity_security_support import (
    NOW,
    FactSource,
    caller,
    claims,
    sign_claims,
    signing_key,
)
from joserfc import jws
from joserfc.util import urlsafe_b64decode, urlsafe_b64encode

from ars.kernel.identity import CallerActorVerifier, IdentityVerificationError

pytestmark = pytest.mark.asyncio


async def test_tampered_payload_fails_signature_first() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    token = sign_claims(key)
    parts = token.split(".")
    raw_bytes = urlsafe_b64decode(parts[1].encode())
    raw = raw_bytes[:-1] + b" " + raw_bytes[-1:]
    parts[1] = urlsafe_b64encode(raw).decode()
    tampered = ".".join(parts)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            tampered, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.calls == ["key"]


async def test_non_object_payload_rejected_before_key_lookup() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}
    token = jws.serialize_compact(header, b"[]", key, algorithms={"EdDSA"})
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.calls == []


async def test_duplicate_issuer_rejected_before_key_lookup() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    payload = json.dumps(claims(), separators=(",", ":"), sort_keys=True)
    payload = payload.replace(
        '"iss":"https://issuer.example"',
        '"iss":"https://evil.example","iss":"https://issuer.example"',
    )
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}
    token = jws.serialize_compact(header, payload, key, algorithms={"EdDSA"})
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.calls == []
