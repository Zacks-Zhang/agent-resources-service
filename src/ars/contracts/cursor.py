"""HMAC-SHA256 opaque keyset cursors for the local ARS list protocol v1."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from importlib.resources import files
from typing import Any

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.schema import ContractValidationError, validate_contract

__all__ = [
    "MAX_CURSOR_CANONICAL_BYTES",
    "MAX_CURSOR_TOKEN_LENGTH",
    "CursorContext",
    "CursorError",
    "decode_cursor",
    "encode_cursor",
]

_DOMAIN = b"ars-list-cursor/v1\0"
_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_CURSOR_TOKEN_LENGTH = 16_384
_SIGNATURE_SEGMENT_LENGTH = (4 * hashlib.sha256().digest_size + 2) // 3
_PAYLOAD_SEGMENT_BUDGET = MAX_CURSOR_TOKEN_LENGTH - _SIGNATURE_SEGMENT_LENGTH - 1
MAX_CURSOR_CANONICAL_BYTES = 3 * (_PAYLOAD_SEGMENT_BUDGET // 4) + max(
    0, _PAYLOAD_SEGMENT_BUDGET % 4 - 1
)
_MIN_KEY_BYTES = 32
_TOKEN_SEGMENTS = 2
_CONTEXT_FIELDS = (
    "operation",
    "sort_version",
    "filter_digest",
    "tenant_id",
    "caller_id",
    "authz_context_hash",
    "snapshot_or_view_digest",
)


class CursorError(ValueError):
    """The cursor is malformed, forged, expired, or bound to another context."""


@dataclass(frozen=True, slots=True)
class CursorContext:
    """Server-side facts that must be identical when continuing a list operation."""

    operation: str
    sort_version: str
    filter_digest: str
    tenant_id: str
    caller_id: str
    authz_context_hash: str
    snapshot_or_view_digest: str


@lru_cache(maxsize=1)
def _cursor_schema() -> dict[str, Any]:
    resource = files("ars.contracts").joinpath("list-cursor.schema.json")
    value = json.loads(resource.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise CursorError("ListCursor schema must be a JSON object")
    return value


def encode_cursor(payload: dict[str, Any], key: bytes) -> str:
    """Validate and encode a ListCursor payload using unpadded base64url."""
    _validate_key(key)
    if not isinstance(payload, dict):
        raise CursorError("cursor payload must be an object")
    try:
        validate_contract(payload, _cursor_schema())
    except ContractValidationError as error:
        raise CursorError(f"invalid cursor payload: {error}") from error
    _validate_keyset(payload)
    canonical = canonical_bytes(payload)
    if len(canonical) > MAX_CURSOR_CANONICAL_BYTES:
        raise CursorError("cursor canonical payload exceeds the byte budget")
    signature = hmac.new(key, _DOMAIN + canonical, hashlib.sha256).digest()
    token = f"{_b64encode(canonical)}.{_b64encode(signature)}"
    _validate_token_length(token)
    return token


def decode_cursor(
    token: str,
    key: bytes,
    *,
    expected: CursorContext,
    now: datetime,
) -> dict[str, Any]:
    """Authenticate and decode a cursor, then enforce its complete continuation context."""
    _validate_key(key)
    if not isinstance(expected, CursorContext):
        raise CursorError("expected context must be a CursorContext")
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise CursorError("now must be a timezone-aware datetime")
    raw_payload, supplied_signature = _split_token(token)
    expected_signature = hmac.new(key, _DOMAIN + raw_payload, hashlib.sha256).digest()
    if not hmac.compare_digest(supplied_signature, expected_signature):
        raise CursorError("cursor signature mismatch")
    payload = _decode_payload(raw_payload)
    try:
        validate_contract(payload, _cursor_schema())
    except ContractValidationError as error:
        raise CursorError(f"invalid cursor payload: {error}") from error
    if not hmac.compare_digest(raw_payload, canonical_bytes(payload)):
        raise CursorError("cursor payload is not canonical JSON")
    _validate_context(payload, expected)
    _validate_keyset(payload)
    _validate_expiry(payload["expires_at"], now)
    return payload


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < _MIN_KEY_BYTES:
        raise CursorError("HMAC key must contain at least 32 bytes")


def _validate_token_length(token: Any) -> None:
    if not isinstance(token, str) or not 1 <= len(token) <= MAX_CURSOR_TOKEN_LENGTH:
        raise CursorError("cursor token has an invalid length")


def _split_token(token: str) -> tuple[bytes, bytes]:
    _validate_token_length(token)
    parts = token.split(".")
    if len(parts) != _TOKEN_SEGMENTS or not all(_SEGMENT.fullmatch(part) for part in parts):
        raise CursorError("cursor token must contain two unpadded base64url segments")
    return _b64decode(parts[0]), _b64decode(parts[1])


def _b64decode(segment: str) -> bytes:
    try:
        decoded = base64.b64decode(
            segment + "=" * (-len(segment) % 4),
            altchars=b"-_",
            validate=True,
        )
    except ValueError as error:
        raise CursorError("invalid base64url segment") from error
    if _b64encode(decoded) != segment:
        raise CursorError("base64url segment is not canonical")
    return decoded


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_payload(raw_payload: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw_payload)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise CursorError("cursor payload is not valid JSON") from error
    if not isinstance(value, dict):
        raise CursorError("cursor payload must be an object")
    return value


def _validate_context(payload: dict[str, Any], expected: CursorContext) -> None:
    for field in _CONTEXT_FIELDS:
        if payload[field] != getattr(expected, field):
            raise CursorError(f"cursor context mismatch: {field}")


def _validate_keyset(payload: dict[str, Any]) -> None:
    sort = payload["sort"]
    keyset = payload["keyset"]
    if len(sort) != len(keyset):
        raise CursorError("keyset length must equal sort field count")
    names = [field["name"] for field in sort]
    if len(names) != len(set(names)):
        raise CursorError("sort field names must be unique")
    if any(field["unique_immutable"] for field in sort[:-1]):
        raise CursorError("only the final sort field may be the immutable tail")
    tail = sort[-1]
    if not tail["unique_immutable"] or tail["value_type"] != "string":
        raise CursorError("final sort field must be a unique immutable string key")
    if tail["nulls"] != "last" or not keyset[-1]:
        raise CursorError("immutable tail must be non-null with nulls=last")
    for field, value in zip(sort, keyset, strict=True):
        _validate_key_value(field, value)


def _validate_key_value(field: dict[str, Any], value: Any) -> None:
    if value is None:
        return
    if field["value_type"] == "string" and not isinstance(value, str):
        raise CursorError(f"keyset value for {field['name']} must be a string")
    if field["value_type"] == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
        raise CursorError(f"keyset value for {field['name']} must be an integer")


def _validate_expiry(expires_at: str, now: datetime) -> None:
    expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    if expires <= now.astimezone(UTC):
        raise CursorError("cursor has expired")
