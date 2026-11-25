"""RFC 8785 JSON Canonicalization Scheme primitives."""

from __future__ import annotations

import hashlib
import math
from decimal import Decimal

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}
_MAX_DECIMAL_POINT = 21
_MIN_DECIMAL_POINT = -6


def _validate_unicode(value: str) -> None:
    if any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError("JSON strings must not contain lone surrogates")


def _quote_string(value: str) -> str:
    _validate_unicode(value)
    output = ['"']
    for character in value:
        escaped = _ESCAPES.get(character)
        if escaped is not None:
            output.append(escaped)
        elif character <= "\x1f":
            output.append(f"\\u{ord(character):04x}")
        else:
            output.append(character)
    output.append('"')
    return "".join(output)


def _utf16_sort_key(value: str) -> bytes:
    _validate_unicode(value)
    return value.encode("utf-16-be")


def _serialize_int(value: int) -> str:
    try:
        as_float = float(value)
    except OverflowError as error:
        raise ValueError("integer is outside the IEEE 754 binary64 domain") from error
    serialized = _serialize_float(as_float)
    original = Decimal(value)
    if Decimal(int(as_float)) != original and Decimal(serialized) != original:
        raise ValueError("integer matches neither the exact nor canonical binary64 value")
    return serialized


def _serialize_float(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError("NaN and infinity are not valid JSON numbers")
    if value == 0:
        return "0"

    sign = "-" if value < 0 else ""
    coefficient, exponent_marker, exponent_text = repr(abs(value)).partition("e")
    exponent = int(exponent_text) if exponent_marker else 0
    integer, _, fraction = coefficient.partition(".")
    combined_digits = integer + fraction
    digits = combined_digits.lstrip("0")

    # n is the decimal point position used by ECMA-262 Number::toString.
    n = len(integer) + exponent - (len(combined_digits) - len(digits))
    digits = digits.rstrip("0")
    digit_count = len(digits)

    if digit_count <= n <= _MAX_DECIMAL_POINT:
        return sign + digits + "0" * (n - digit_count)
    if 0 < n <= _MAX_DECIMAL_POINT:
        return sign + digits[:n] + "." + digits[n:]
    if _MIN_DECIMAL_POINT < n <= 0:
        return sign + "0." + "0" * (-n) + digits

    scientific_exponent = n - 1
    fraction_part = "." + digits[1:] if digit_count > 1 else ""
    exponent_sign = "+" if scientific_exponent >= 0 else ""
    return f"{sign}{digits[0]}{fraction_part}e{exponent_sign}{scientific_exponent}"


def _serialize(value: object) -> str:
    if value is None:
        serialized = "null"
    elif isinstance(value, bool):
        serialized = "true" if value else "false"
    elif isinstance(value, int):
        serialized = _serialize_int(value)
    elif isinstance(value, float):
        serialized = _serialize_float(value)
    elif isinstance(value, str):
        serialized = _quote_string(value)
    elif isinstance(value, list):
        serialized = "[" + ",".join(_serialize(item) for item in value) + "]"
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
        members = (
            _quote_string(key) + ":" + _serialize(value[key])
            for key in sorted(value, key=_utf16_sort_key)
        )
        serialized = "{" + ",".join(members) + "}"
    else:
        raise TypeError(f"unsupported JSON value type: {type(value).__name__}")
    return serialized


def canonical_bytes(value: object) -> bytes:
    """Return the RFC 8785 canonical JSON representation as UTF-8 bytes.

    Only JSON-compatible ``dict``, ``list``, ``str``, ``bool``, ``int``,
    ``float`` and ``None`` values are accepted. An integer must equal either
    the exact binary64 value or the decimal value of its canonical serialization,
    so canonicalization cannot silently discard integer precision.
    """

    return _serialize(value).encode("utf-8")


def sha256_digest(value: object) -> str:
    """Return SHA-256 of the canonical bytes as 64 lowercase hex characters."""

    return hashlib.sha256(canonical_bytes(value)).hexdigest()
