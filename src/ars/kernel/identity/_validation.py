"""Shared validation for identity facts and signed values."""

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from hashlib import sha256
from typing import TypeVar, cast
from unicodedata import normalize

from ars.contracts.canonicalization import canonical_bytes

T = TypeVar("T")
MAX_SAFE_INTEGER = 9_007_199_254_740_991
DIGEST_HEX_LENGTH = 64
_UTC_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def strict_identity_text(value: str, field: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{field} is invalid") from None
    if normalize("NFC", value) != value:
        raise ValueError(f"{field} is not NFC")
    return value


def nonempty(value: str, field: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value or "\x00" in value:
        raise ValueError(f"{field} is invalid")
    return strict_identity_text(value, field)


def string_tuple(
    values: Iterable[str], field: str, *, require_item: bool = True
) -> tuple[str, ...]:
    result = tuple(values)
    if require_item and not result:
        raise ValueError(f"{field} is empty")
    if len(set(result)) != len(result):
        raise ValueError(f"{field} contains duplicates")
    for value in result:
        nonempty(value, field)
    return result


def sha256_digest(value: object, domain: str) -> str:
    raw = domain.encode("ascii") + canonical_bytes(value)
    return f"sha256:{sha256(raw).hexdigest()}"


def scope_set_digest(scopes: Iterable[str]) -> str:
    normalized = string_tuple(sorted(set(scopes)), "effective_scopes", require_item=False)
    return sha256_digest(list(normalized), "effective-scope-set/v1")


def ensure_digest(value: str, field: str) -> str:
    nonempty(value, field)
    prefix, separator, hexadecimal = value.partition(":")
    if (
        prefix != "sha256"
        or separator != ":"
        or len(hexadecimal) != DIGEST_HEX_LENGTH
        or any(character not in "0123456789abcdef" for character in hexadecimal)
    ):
        raise ValueError(f"{field} is invalid")
    return value


def timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: str, field: str) -> datetime:
    nonempty(value, field)
    if _UTC_TIMESTAMP.fullmatch(value) is None:
        raise ValueError(f"{field} is not UTC")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise ValueError(f"{field} is invalid") from error
    return parsed.astimezone(UTC)


def aware_utc(value: datetime, field: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware")
    return value.astimezone(UTC)


def safe_integer(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_SAFE_INTEGER:
        raise ValueError(f"{field} is invalid")
    return value


def positive_integer(value: object, field: str, *, allow_zero: bool = True) -> int:
    parsed = safe_integer(value, field)
    if not allow_zero and parsed == 0:
        raise ValueError(f"{field} is invalid")
    return parsed


def mapping_value(value: object, field: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{field} is invalid")
    return cast(dict[str, object], value)
