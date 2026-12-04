"""EdDSA JWS 签名与验签：envelope 覆盖目录摘要、AliasMap 摘要与签名 key 版本。"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from joserfc import jwk, jws
from joserfc.errors import JoseError
from joserfc.util import urlsafe_b64decode

from ars.contracts.canonicalization import canonical_bytes

from ._validation import ensure_json_object
from .catalog import CapabilitySnapshot
from .errors import SigningKeyUnusable
from .keys import KeyState, SigningKey, can_verify

ENVELOPE_TYPE = "ars-mcp-capability-view/v1"
TOKEN_TYPE = "ars-mcp-capability-view+jws"
_HEADER_MEMBERS = frozenset({"alg", "kid", "typ"})
_ENVELOPE_MEMBERS = frozenset(
    {
        "envelope_type",
        "workspace_id",
        "snapshot_digest",
        "alias_map_digest",
        "signing_key_id",
        "signing_key_revision",
    }
)
_PRIVATE_MEMBERS = frozenset({"crv", "kty", "x", "d"})
_REGISTRY = jws.JWSRegistry(algorithms={"EdDSA"}, strict_check_header=True)


@dataclass(frozen=True, slots=True)
class SigningEnvelope:
    """签名所覆盖的规范化 envelope 字段。"""

    workspace_id: str
    snapshot_digest: str
    alias_map_digest: str
    signing_key_id: str
    signing_key_revision: int


@dataclass(frozen=True, slots=True)
class VerifiedEnvelope:
    """验签通过后的不可变结果，供上层缓存与审计使用。"""

    envelope: SigningEnvelope
    header: Mapping[str, str]
    payload: bytes


def envelope_payload(snapshot: CapabilitySnapshot) -> bytes:
    """构造 JWS payload：以 SHA-256 摘要承诺完整 canonical snapshot 与 AliasMap。"""

    return canonical_bytes(
        {
            "envelope_type": ENVELOPE_TYPE,
            "workspace_id": snapshot.workspace_id,
            "snapshot_digest": snapshot.snapshot_digest,
            "alias_map_digest": snapshot.alias_map_digest,
            "signing_key_id": snapshot.signing_key_id,
            "signing_key_revision": snapshot.signing_key_revision,
        }
    )


def _pairs_no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _reject_constant(value: str) -> object:
    raise ValueError(f"non-finite JSON number: {value}")


def _strict_json(value: bytes) -> dict[str, object]:
    parsed: object = json.loads(
        value.decode("utf-8"),
        object_pairs_hook=_pairs_no_duplicates,
        parse_constant=_reject_constant,
    )
    if not isinstance(parsed, dict) or any(not isinstance(key, str) for key in parsed):
        raise ValueError("payload must be a JSON object")
    return parsed


def _private_key(private_jwk: Mapping[str, object]) -> jwk.Key:
    try:
        value = ensure_json_object(private_jwk, "private_jwk")
    except ValueError as error:
        raise SigningKeyUnusable("private_jwk must be a JSON object") from error
    if (
        set(value) != _PRIVATE_MEMBERS
        or value["kty"] != "OKP"
        or value["crv"] != "Ed25519"
        or not isinstance(value["x"], str)
        or not isinstance(value["d"], str)
    ):
        raise SigningKeyUnusable("private_jwk must be an Ed25519 private JWK")
    typed: dict[str, str | list[str]] = {
        name: str(value[name]) for name in ("crv", "kty", "x", "d")
    }
    try:
        return jwk.import_key(typed, "OKP")
    except (JoseError, ValueError, TypeError) as error:
        raise SigningKeyUnusable("private_jwk cannot be imported") from error


def sign_envelope(
    payload: bytes,
    *,
    key_id: str,
    key_revision: int,
    private_jwk: Mapping[str, object],
) -> str:
    """用指定 key revision 签署 envelope，返回 JWS compact。"""

    if not isinstance(key_id, str) or not key_id:
        raise SigningKeyUnusable("key_id must be a non-empty identifier")
    if isinstance(key_revision, bool) or not isinstance(key_revision, int) or key_revision < 1:
        raise SigningKeyUnusable("key_revision must be a positive integer")
    key = _private_key(private_jwk)
    try:
        return jws.serialize_compact(
            {"alg": "EdDSA", "kid": key_id, "typ": TOKEN_TYPE},
            payload,
            key,
            algorithms=["EdDSA"],
        )
    except (JoseError, ValueError, TypeError) as error:
        raise SigningKeyUnusable("envelope signing failed") from error


def _public_key(key: SigningKey) -> jwk.Key:
    raw = key.public_key_jwk
    typed: dict[str, str | list[str]] = {name: str(raw[name]) for name in ("crv", "kty", "x")}
    try:
        return jwk.import_key(typed, "OKP")
    except (JoseError, ValueError, TypeError) as error:
        raise SigningKeyUnusable("public key cannot be imported") from error


def _parse_compact(compact: str) -> tuple[jws.CompactSignature, dict[str, object]]:
    try:
        parsed = jws.extract_compact(compact.encode("ascii"), registry=_REGISTRY)
        header = _strict_json(urlsafe_b64decode(parsed.segments["header"]))
    except (
        UnicodeEncodeError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        JoseError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
    ) as error:
        raise SigningKeyUnusable("view signature is not a valid compact JWS") from error
    return parsed, header


def _validated_header(header: dict[str, object], key_id: str) -> dict[str, str]:
    if set(header) != _HEADER_MEMBERS:
        raise SigningKeyUnusable("view signature header members are invalid")
    if header["alg"] != "EdDSA" or header["typ"] != TOKEN_TYPE:
        raise SigningKeyUnusable("view signature algorithm or type is invalid")
    if not isinstance(header["kid"], str) or header["kid"] != key_id:
        raise SigningKeyUnusable("view signature key id does not match the signing key")
    return {name: str(header[name]) for name in _HEADER_MEMBERS}


def _envelope(value: dict[str, object], snapshot: CapabilitySnapshot) -> SigningEnvelope:
    if set(value) != _ENVELOPE_MEMBERS:
        raise SigningKeyUnusable("view signature envelope members are invalid")
    strings = (
        value["workspace_id"],
        value["snapshot_digest"],
        value["alias_map_digest"],
        value["signing_key_id"],
    )
    if not all(isinstance(item, str) for item in strings):
        raise SigningKeyUnusable("view signature envelope text fields are invalid")
    revision = value["signing_key_revision"]
    if isinstance(revision, bool) or not isinstance(revision, int):
        raise SigningKeyUnusable("view signature envelope revision is invalid")
    envelope = SigningEnvelope(
        workspace_id=str(value["workspace_id"]),
        snapshot_digest=str(value["snapshot_digest"]),
        alias_map_digest=str(value["alias_map_digest"]),
        signing_key_id=str(value["signing_key_id"]),
        signing_key_revision=revision,
    )
    expected = (
        snapshot.workspace_id,
        snapshot.snapshot_digest,
        snapshot.alias_map_digest,
        snapshot.signing_key_id,
        snapshot.signing_key_revision,
    )
    actual = (
        envelope.workspace_id,
        envelope.snapshot_digest,
        envelope.alias_map_digest,
        envelope.signing_key_id,
        envelope.signing_key_revision,
    )
    if actual != expected or value["envelope_type"] != ENVELOPE_TYPE:
        raise SigningKeyUnusable("view signature envelope does not match the snapshot")
    return envelope


def verify_envelope(
    compact: str,
    *,
    snapshot: CapabilitySnapshot,
    key: SigningKey,
    now: datetime,
) -> VerifiedEnvelope:
    """同时验证 envelope、key id/revision、当前 revision、状态、有效期与签名。"""

    if not isinstance(compact, str) or not compact:
        raise SigningKeyUnusable("view signature must be a non-empty string")
    if key.key_id != snapshot.signing_key_id:
        raise SigningKeyUnusable("signing key id does not match the snapshot")
    if key.state is KeyState.ACTIVE and key.key_revision != snapshot.signing_key_revision:
        raise SigningKeyUnusable("snapshot was signed by a superseded key revision")
    # RETIRING 只验证既有 snapshot：这些 snapshot 由更早的 ACTIVE revision 签署。
    if key.state is KeyState.RETIRING and snapshot.signing_key_revision >= key.key_revision:
        raise SigningKeyUnusable("retiring key cannot verify its own or a later key revision")
    if not can_verify(
        state=key.state,
        now=now,
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=key.retire_at,
    ):
        raise SigningKeyUnusable("signing key is not usable at the requested time")
    parsed, header = _parse_compact(compact)
    validated = _validated_header(header, key.key_id)
    if not jws.validate_compact(parsed, _public_key(key), registry=_REGISTRY):
        raise SigningKeyUnusable("view signature is invalid")
    try:
        payload = _strict_json(parsed.payload)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
        raise SigningKeyUnusable("view signature payload is invalid") from error
    return VerifiedEnvelope(
        envelope=_envelope(payload, snapshot), header=validated, payload=parsed.payload
    )


class JwsSnapshotSigner:
    """SnapshotSigner 端口的 joserfc 实现。"""

    def sign(
        self,
        payload: bytes,
        *,
        key_id: str,
        key_revision: int,
        private_jwk: Mapping[str, object],
    ) -> str:
        return sign_envelope(
            payload, key_id=key_id, key_revision=key_revision, private_jwk=private_jwk
        )

    def verify(
        self,
        compact: str,
        *,
        snapshot: CapabilitySnapshot,
        key: SigningKey,
        now: datetime,
    ) -> VerifiedEnvelope:
        return verify_envelope(compact, snapshot=snapshot, key=key, now=now)
