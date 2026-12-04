from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta
from typing import cast

import pytest
from capability_support import (
    NOW,
    KeySpec,
    MappingSpec,
    SnapshotSpec,
    key_pair,
    make_key,
    make_mapping,
    make_snapshot,
)
from joserfc import jwk, jws
from joserfc.util import urlsafe_b64encode

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.mcp.domain.errors import SigningKeyUnusable
from ars.domains.mcp.domain.keys import KeyState
from ars.domains.mcp.domain.signing import (
    ENVELOPE_TYPE,
    TOKEN_TYPE,
    JwsSnapshotSigner,
    envelope_payload,
    sign_envelope,
    verify_envelope,
)


def signed(
    *, state: KeyState = KeyState.ACTIVE, revision: int = 1, locator: str = "tool://alpha"
) -> tuple:
    private, public = key_pair()
    key = make_key(
        KeySpec(
            state=KeyState.ACTIVE,
            revision=revision,
            public_jwk=public,
        )
    )
    mapping = make_mapping(MappingSpec(original_locator=locator, public_name=locator))
    snapshot = make_snapshot([mapping], SnapshotSpec(signing_key_revision=revision))
    compact = sign_envelope(
        envelope_payload(snapshot),
        key_id=key.key_id,
        key_revision=revision,
        private_jwk=private,
    )
    if state is not KeyState.ACTIVE:
        key = replace(
            key,
            key_revision=revision + 1,
            state=state,
            retire_at=NOW if state is KeyState.RETIRING else None,
            revocation_id="rev-1" if state is KeyState.REVOKED else None,
            revocation_reason="revoked" if state is KeyState.REVOKED else None,
            supersedes_revision=revision,
        )
    return key, snapshot, compact, private


def test_envelope_payload_is_canonical() -> None:
    key, snapshot, _, _ = signed()
    payload = envelope_payload(snapshot)
    assert payload == envelope_payload(snapshot)
    assert snapshot.snapshot_digest.encode() in payload
    assert key.key_id.encode() in payload
    assert canonical_bytes({"x": 1}) != payload


def test_sign_and_verify_success() -> None:
    key, snapshot, compact, _ = signed()
    verified = verify_envelope(compact, snapshot=snapshot, key=key, now=NOW)
    assert verified.envelope.snapshot_digest == snapshot.snapshot_digest
    assert verified.envelope.signing_key_revision == snapshot.signing_key_revision
    assert verified.header == {"alg": "EdDSA", "kid": key.key_id, "typ": TOKEN_TYPE}
    assert verified.payload == envelope_payload(snapshot)


def test_verify_accepts_retiring_key() -> None:
    key, snapshot, compact, _ = signed(state=KeyState.RETIRING)
    assert verify_envelope(compact, snapshot=snapshot, key=key, now=NOW).envelope


def test_verify_rejects_revoked_key() -> None:
    key, snapshot, compact, _ = signed(state=KeyState.REVOKED)
    with pytest.raises(SigningKeyUnusable):
        verify_envelope(compact, snapshot=snapshot, key=key, now=NOW)


def test_verify_rejects_key_id_and_revision_drift() -> None:
    key, snapshot, compact, _ = signed()
    with pytest.raises(SigningKeyUnusable, match="key id"):
        verify_envelope(
            compact, snapshot=replace(snapshot, signing_key_id="key-2"), key=key, now=NOW
        )
    retiring = replace(key, key_revision=2, state=KeyState.RETIRING)
    verified = verify_envelope(compact, snapshot=snapshot, key=retiring, now=NOW)
    assert verified.envelope.signing_key_revision == snapshot.signing_key_revision
    with pytest.raises(SigningKeyUnusable, match="retiring key"):
        verify_envelope(
            compact,
            snapshot=snapshot,
            key=replace(retiring, key_revision=1),
            now=NOW,
        )


def test_verify_rejects_out_of_window_and_retired_key() -> None:
    key, snapshot, compact, _ = signed()
    with pytest.raises(SigningKeyUnusable, match="not usable"):
        verify_envelope(
            compact, snapshot=snapshot, key=key, now=key.not_after + timedelta(seconds=1)
        )
    retiring, retiring_snapshot, retiring_compact, _ = signed(state=KeyState.RETIRING)
    retired = replace(retiring, retire_at=NOW - timedelta(seconds=1))
    with pytest.raises(SigningKeyUnusable, match="not usable"):
        verify_envelope(retiring_compact, snapshot=retiring_snapshot, key=retired, now=NOW)


@pytest.mark.parametrize("compact", ["", "not-a-jws", "a.b", 1])
def test_verify_rejects_malformed_compact(compact: object) -> None:
    key, snapshot, _, _ = signed()
    with pytest.raises(SigningKeyUnusable):
        verify_envelope(cast("str", compact), snapshot=snapshot, key=key, now=NOW)


def sign_payload(payload: bytes, *, header: dict, key, private) -> str:
    del key
    private_key = jwk.import_key(private, "OKP")
    return jws.serialize_compact(header, payload, private_key, algorithms=["EdDSA"])


def with_header(compact: str, header: dict) -> str:
    _, payload, signature = compact.split(".")
    segment = urlsafe_b64encode(canonical_bytes(header)).decode()
    return f"{segment}.{payload}.{signature}"


def test_verify_rejects_invalid_header() -> None:
    key, snapshot, compact, _ = signed()
    payload = envelope_payload(snapshot)
    del payload
    base = {"alg": "EdDSA", "kid": key.key_id, "typ": TOKEN_TYPE}
    extra = with_header(compact, {**base, "extra": "x"})
    with pytest.raises(SigningKeyUnusable, match="header members"):
        verify_envelope(extra, snapshot=snapshot, key=key, now=NOW)
    wrong_type = with_header(compact, {**base, "typ": "JWT"})
    with pytest.raises(SigningKeyUnusable, match="algorithm or type"):
        verify_envelope(wrong_type, snapshot=snapshot, key=key, now=NOW)
    wrong_kid = with_header(compact, {**base, "kid": "key-2"})
    with pytest.raises(SigningKeyUnusable, match="key id"):
        verify_envelope(wrong_kid, snapshot=snapshot, key=key, now=NOW)


def test_verify_rejects_non_string_kid() -> None:
    key, snapshot, compact, _ = signed()
    header = {"alg": "EdDSA", "kid": 1, "typ": TOKEN_TYPE}
    with pytest.raises(SigningKeyUnusable, match="key id"):
        verify_envelope(with_header(compact, header), snapshot=snapshot, key=key, now=NOW)


def test_verify_rejects_unimportable_public_key() -> None:
    key, snapshot, compact, _ = signed()
    broken = replace(key, public_key_jwk={"kty": "OKP", "crv": "Ed25519", "x": "not-base64!"})
    with pytest.raises(SigningKeyUnusable, match="public key"):
        verify_envelope(compact, snapshot=snapshot, key=broken, now=NOW)


def test_verify_rejects_non_finite_payload_number() -> None:
    key, snapshot, _, private = signed()
    compact = sign_payload(
        b'{"envelope_type":NaN}',
        header={"alg": "EdDSA", "kid": key.key_id, "typ": TOKEN_TYPE},
        key=key,
        private=private,
    )
    with pytest.raises(SigningKeyUnusable, match="payload is invalid"):
        verify_envelope(compact, snapshot=snapshot, key=key, now=NOW)


def test_sign_envelope_rejects_non_object_private_jwk() -> None:
    key, snapshot, _, _ = signed()
    with pytest.raises(SigningKeyUnusable, match="JSON object"):
        sign_envelope(
            envelope_payload(snapshot),
            key_id=key.key_id,
            key_revision=1,
            private_jwk=cast("Mapping[str, object]", ["not-a-mapping"]),
        )


def test_sign_envelope_reports_serialization_failure() -> None:
    key, _, _, private = signed()
    with pytest.raises(SigningKeyUnusable, match="signing failed"):
        sign_envelope(
            cast("bytes", None),
            key_id=key.key_id,
            key_revision=1,
            private_jwk=private,
        )


def test_verify_rejects_tampered_signature_and_payload() -> None:
    key, snapshot, compact, _ = signed()
    header, payload, signature = compact.split(".")
    flipped = signature[:-2] + ("AA" if signature[-2:] != "AA" else "BB")
    with pytest.raises(SigningKeyUnusable, match="invalid"):
        verify_envelope(f"{header}.{payload}.{flipped}", snapshot=snapshot, key=key, now=NOW)
    with pytest.raises(SigningKeyUnusable, match="invalid"):
        verify_envelope(f"{header}.eyJub3QiOjF9.{signature}", snapshot=snapshot, key=key, now=NOW)


def test_verify_rejects_signed_envelope_for_another_snapshot() -> None:
    key, snapshot, _, private = signed()
    other = make_snapshot(
        [make_mapping(MappingSpec(original_locator="tool://beta", public_name="beta"))]
    )
    compact = sign_envelope(
        envelope_payload(other), key_id=key.key_id, key_revision=1, private_jwk=private
    )
    with pytest.raises(SigningKeyUnusable, match="does not match"):
        verify_envelope(compact, snapshot=snapshot, key=key, now=NOW)


@pytest.mark.parametrize(
    "payload",
    [
        canonical_bytes({"workspace_id": "ws-1"}),
        canonical_bytes(
            {
                "envelope_type": ENVELOPE_TYPE,
                "workspace_id": "ws-1",
                "snapshot_digest": "sha256:" + "a" * 64,
                "alias_map_digest": "sha256:" + "b" * 64,
                "signing_key_id": "key-1",
                "signing_key_revision": "1",
            }
        ),
        canonical_bytes(
            {
                "envelope_type": ENVELOPE_TYPE,
                "workspace_id": 1,
                "snapshot_digest": "sha256:" + "a" * 64,
                "alias_map_digest": "sha256:" + "b" * 64,
                "signing_key_id": "key-1",
                "signing_key_revision": 1,
            }
        ),
        b'{"envelope_type":"x","envelope_type":"x"}',
        b"[]",
    ],
)
def test_verify_rejects_invalid_envelope_payload(payload: bytes) -> None:
    key, snapshot, _, private = signed()
    compact = sign_payload(
        payload,
        header={"alg": "EdDSA", "kid": key.key_id, "typ": TOKEN_TYPE},
        key=key,
        private=private,
    )
    with pytest.raises(SigningKeyUnusable):
        verify_envelope(compact, snapshot=snapshot, key=key, now=NOW)


def test_verify_rejects_wrong_envelope_type() -> None:
    key, snapshot, _, private = signed()
    payload = canonical_bytes(
        {
            "envelope_type": "other/v1",
            "workspace_id": snapshot.workspace_id,
            "snapshot_digest": snapshot.snapshot_digest,
            "alias_map_digest": snapshot.alias_map_digest,
            "signing_key_id": snapshot.signing_key_id,
            "signing_key_revision": snapshot.signing_key_revision,
        }
    )
    compact = sign_payload(
        payload,
        header={"alg": "EdDSA", "kid": key.key_id, "typ": TOKEN_TYPE},
        key=key,
        private=private,
    )
    with pytest.raises(SigningKeyUnusable, match="does not match"):
        verify_envelope(compact, snapshot=snapshot, key=key, now=NOW)


def test_sign_envelope_validation() -> None:
    key, snapshot, _, private = signed()
    payload = envelope_payload(snapshot)
    with pytest.raises(SigningKeyUnusable, match="key_id"):
        sign_envelope(payload, key_id="", key_revision=1, private_jwk=private)
    for revision in (True, 0):
        with pytest.raises(SigningKeyUnusable, match="key_revision"):
            sign_envelope(payload, key_id=key.key_id, key_revision=revision, private_jwk=private)
    for broken in (
        {**private, "extra": "x"},
        {**private, "kty": "EC"},
        {**private, "crv": "P-256"},
        {**private, "d": 1},
        {**private, "d": "not-base64!"},
    ):
        with pytest.raises(SigningKeyUnusable, match="private_jwk"):
            sign_envelope(payload, key_id=key.key_id, key_revision=1, private_jwk=broken)


def test_jws_snapshot_signer_delegates() -> None:
    key, snapshot, _, private = signed()
    signer = JwsSnapshotSigner()
    compact = signer.sign(
        envelope_payload(snapshot), key_id=key.key_id, key_revision=1, private_jwk=private
    )
    verified = signer.verify(compact, snapshot=snapshot, key=key, now=NOW)
    assert verified.envelope.snapshot_digest == snapshot.snapshot_digest
