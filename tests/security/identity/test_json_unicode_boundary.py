import base64
import json
from copy import deepcopy
from dataclasses import replace
from typing import Any

import pytest
from identity_security_support import (
    NOW,
    FactSource,
    caller,
    claims,
    key_fact,
    sign_claims,
    signing_key,
)
from joserfc import jws

from ars.kernel.identity import CallerActorVerifier, IdentityVerificationError, _assertion_support
from ars.kernel.identity.claim_parser import claims_from_mapping

pytestmark = pytest.mark.asyncio

DEEP = b'{"iss":"issuer-a","x":' + b"[" * 20000 + b"0" + b"]" * 20000 + b"}"
MARKER = "sentinel-json-document"
DEEP_HEADER = (
    '{"alg":"EdDSA","kid":"key-1","typ":"JWT","marker":"'
    + MARKER
    + '","nested":'
    + "[" * 20000
    + "null"
    + "]" * 20000
    + "}"
)
DEEP_JWK = (
    '{"crv":"Ed25519","kty":"OKP","x":"AA","marker":"'
    + MARKER
    + '","nested":'
    + "[" * 20000
    + "null"
    + "]" * 20000
    + "}"
)
MALFORMED_JWK = '{"crv":"Ed25519","kty":"OKP","x":"AA","marker":"' + MARKER


def _compact(header: bytes, payload: bytes) -> str:
    def encoded(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    return f"{encoded(header)}.{encoded(payload)}.A"


@pytest.mark.parametrize("payload", [b"", b"\xff", b'{"iss":"issuer-a",}', b"[]", DEEP])
async def test_parse_errors_are_uniform(payload: bytes) -> None:
    key = signing_key()
    source = FactSource.valid(key)
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}
    token = jws.serialize_compact(header, payload, key, algorithms={"EdDSA"})
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "claims_invalid"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert source.calls == []


async def test_duplicate_json_does_not_retain_payload() -> None:
    key = signing_key()
    source = FactSource.valid(key)
    payload = json.dumps(claims(), separators=(",", ":"), sort_keys=True)
    marker = '"jti":"sentinel-assertion-jti"'
    duplicate = marker + "," + marker.replace("sentinel-assertion-jti", "other")
    payload = payload.replace(marker, duplicate)
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}
    token = jws.serialize_compact(header, payload, key, algorithms={"EdDSA"})
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert "sentinel-assertion-jti" not in repr(caught.value)
    assert source.calls == []


def _mutate(path: tuple[str | int, ...], value: object) -> dict[str, object]:
    result = deepcopy(claims())
    target: Any = result
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    return result


NFD = "e\u0301"
SURROGATE = "\ud800"

BAD_TEXT_CASES: list[tuple[tuple[str | int, ...], object]] = [
    (("sub",), NFD),
    (("aud",), NFD),
    (("scope",), ["tasks:read" + SURROGATE]),
    (("workspace_scope",), ["workspace-a" + NFD]),
    (("end_user", "subject"), SURROGATE),
]
BAD_TEXT_CASES.extend(
    [
        (("agent", "id"), NFD),
        (("session", "epoch"), SURROGATE),
        (("delegation_chain", 0, "subject"), NFD),
        (("jti",), SURROGATE),
    ]
)


@pytest.mark.parametrize(("path", "value"), BAD_TEXT_CASES)
async def test_claims_reject_bad_identity_text(path: tuple[str | int, ...], value: object) -> None:
    key = signing_key()
    source = FactSource.valid(key)
    token = sign_claims(key, _mutate(path, value))
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "claims_invalid"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert source.calls == ["key"]


async def test_digest_failure_is_converted(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_: object) -> str:
        raise ValueError("unsafe")

    monkeypatch.setattr("ars.kernel.identity.models.actor_context_digest", fail)
    key = signing_key()
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "claims_invalid"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


async def test_evidence_hashing_failure_is_converted(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_: object, __: str) -> str:
        raise ValueError("unsafe")

    monkeypatch.setattr(_assertion_support, "sha256_digest", fail)
    with pytest.raises(IdentityVerificationError) as caught:
        _assertion_support.evidence(
            claims_from_mapping(claims()),
            NOW,
            library_version="joserfc",
            instance_id=None,
            request_id="evidence-failure",
        )
    assert caught.value.reason == "claims_invalid"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "number",
    ["1e-9999", "1.0000000000000000001", "1e9999"],
    ids=["underflow", "precision-loss", "overflow"],
)
async def test_signed_unrepresentable_number_rejected_before_key_lookup(number: str) -> None:
    key = signing_key()
    source = FactSource.valid(key)
    payload = json.dumps(claims(), separators=(",", ":"), sort_keys=True)
    payload = payload[:-1] + f',"unrepresentable":{number}}}'
    header = {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"}
    token = jws.serialize_compact(header, payload, key, algorithms={"EdDSA"})
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "claims_invalid"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert "sentinel-assertion-jti" not in repr(caught.value)
    assert source.calls == []


@pytest.mark.parametrize(
    "public_key",
    [DEEP_JWK, MALFORMED_JWK],
    ids=["deep-20000", "malformed"],
)
async def test_malformed_jwk_document_has_no_exception_context(public_key: str) -> None:
    key = signing_key()
    source = FactSource.valid(key).changed(
        signing_key=replace(key_fact(key), public_key=public_key)
    )
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "key_mismatch"
    assert caught.value.args == ("identity verification failed",)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert MARKER not in str(caught.value)
    assert MARKER not in repr(caught.value)
    assert source.calls == ["key"]


@pytest.mark.parametrize(
    "header",
    [('{"alg":"EdDSA","kid":"' + MARKER).encode(), DEEP_HEADER.encode()],
    ids=["malformed", "deep-20000"],
)
async def test_malformed_header_document_has_no_exception_context(header: bytes) -> None:
    key = signing_key()
    source = FactSource.valid(key)
    payload = json.dumps(claims(), separators=(",", ":"), sort_keys=True).encode()
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(source).verify(
            _compact(header, payload),
            caller(),
            "ars://resource",
            "workspace-a",
            now=NOW,
        )
    assert caught.value.reason == "assertion_invalid"
    assert caught.value.args == ("identity verification failed",)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert MARKER not in str(caught.value)
    assert MARKER not in repr(caught.value)
    assert source.calls == []
