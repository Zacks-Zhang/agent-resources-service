import hashlib
import struct

import pytest

from ars.contracts import canonical_bytes, sha256_digest


def _double_from_hex(bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(bits))[0]


def test_rfc8785_sample_object() -> None:
    value = {
        "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27],
        "string": '€$\u000f\nA\'B"\\"/',
        "literals": [None, True, False],
    }

    assert (
        canonical_bytes(value)
        == (
            '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,'
            '0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\"/"}'
        ).encode()
    )


def test_rfc8785_utf16_property_order() -> None:
    value = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "😀": "Emoji: Grinning Face",
        "\x80": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }

    assert (
        canonical_bytes(value)
        == (
            '{"\\r":"Carriage Return","1":"One","\x80":"Control",'
            '"ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign",'
            '"😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}'
        ).encode()
    )


def test_string_escaping_preserves_non_ascii_and_array_order() -> None:
    controls = "".join(chr(codepoint) for codepoint in range(0x20))
    value = [controls, "中文 é e\u0301 😀 \u2028 /", [3, 1, 2]]

    assert (
        canonical_bytes(value)
        == (
            '["\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n'
            "\\u000b\\f\\r\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015"
            '\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f",'
            '"中文 é é 😀 \u2028 /",[3,1,2]]'
        ).encode()
    )


def test_deep_nested_objects_and_empty_containers() -> None:
    value = {"z": [{"d": {"c": [{"b": 2, "a": [True, None]}]}}, {}, []], "a": 0}

    expected = b'{"a":0,"z":[{"d":{"c":[{"a":[true,null],"b":2}]}},{},[]]}'
    assert canonical_bytes(value) == expected


@pytest.mark.parametrize(
    ("bits", "expected"),
    [
        ("0000000000000000", "0"),
        ("8000000000000000", "0"),
        ("0000000000000001", "5e-324"),
        ("8000000000000001", "-5e-324"),
        ("7fefffffffffffff", "1.7976931348623157e+308"),
        ("ffefffffffffffff", "-1.7976931348623157e+308"),
        ("4340000000000000", "9007199254740992"),
        ("c340000000000000", "-9007199254740992"),
        ("4430000000000000", "295147905179352830000"),
        ("44b52d02c7e14af5", "9.999999999999997e+22"),
        ("44b52d02c7e14af6", "1e+23"),
        ("44b52d02c7e14af7", "1.0000000000000001e+23"),
        ("444b1ae4d6e2ef4e", "999999999999999700000"),
        ("444b1ae4d6e2ef4f", "999999999999999900000"),
        ("444b1ae4d6e2ef50", "1e+21"),
        ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
        ("3eb0c6f7a0b5ed8d", "0.000001"),
        ("41b3de4355555553", "333333333.3333332"),
        ("41b3de4355555554", "333333333.33333325"),
        ("41b3de4355555555", "333333333.3333333"),
        ("41b3de4355555556", "333333333.3333334"),
        ("41b3de4355555557", "333333333.33333343"),
        ("becbf647612f3696", "-0.0000033333333333333333"),
        ("43143ff3c1cb0959", "1424953923781206.2"),
    ],
)
def test_rfc8785_number_samples(bits: str, expected: str) -> None:
    assert canonical_bytes(_double_from_hex(bits)) == expected.encode()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, b"null"),
        (True, b"true"),
        (False, b"false"),
        (0, b"0"),
        (-1, b"-1"),
        (2**53, b"9007199254740992"),
        (2**68, b"295147905179352830000"),
        (1.0, b"1"),
        (100.0, b"100"),
        (0.1, b"0.1"),
        (1e20, b"100000000000000000000"),
        (1e21, b"1e+21"),
        (1e-6, b"0.000001"),
        (1e-7, b"1e-7"),
        (-0.0, b"0"),
    ],
)
def test_scalar_serialization(value: object, expected: bytes) -> None:
    assert canonical_bytes(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (295147905179352830000, b"295147905179352830000"),
        (295147905179352825856, b"295147905179352830000"),
        (-295147905179352830000, b"-295147905179352830000"),
        (-295147905179352825856, b"-295147905179352830000"),
    ],
)
def test_integer_matches_exact_or_canonical_binary64_decimal(value: int, expected: bytes) -> None:
    assert canonical_bytes(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        2**53 + 1,
        2**53 + 3,
        -(2**53) - 1,
        -(2**53) - 3,
        295147905179352825855,
        295147905179352830001,
        -295147905179352825855,
        -295147905179352830001,
    ],
)
def test_rejects_third_lossy_integer_decimal(value: int) -> None:
    with pytest.raises(ValueError, match="integer"):
        canonical_bytes(value)


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), float("-inf"), {"nested": [float("nan")]}],
)
def test_rejects_non_finite_floats(value: object) -> None:
    with pytest.raises(ValueError, match="NaN and infinity"):
        canonical_bytes(value)


@pytest.mark.parametrize("value", [2**53 + 1, -(2**53) - 1, 10**400])
def test_rejects_integers_that_would_lose_binary64_precision(value: int) -> None:
    with pytest.raises(ValueError, match="integer"):
        canonical_bytes(value)


@pytest.mark.parametrize("key", [1, True, None, ("key",)])
def test_rejects_non_string_object_keys(key: object) -> None:
    with pytest.raises(TypeError, match="keys must be strings"):
        canonical_bytes({key: "value"})


@pytest.mark.parametrize(
    "value",
    ["\ud800", "prefix\udfff", {"\ud800": 0}, {"valid": ["\udfff"]}],
)
def test_rejects_lone_surrogates(value: object) -> None:
    with pytest.raises(ValueError, match="lone surrogates"):
        canonical_bytes(value)


@pytest.mark.parametrize("value", [b"bytes", (1, 2), {1, 2}, object()])
def test_rejects_unsupported_types(value: object) -> None:
    with pytest.raises(TypeError, match="unsupported JSON value type"):
        canonical_bytes(value)


def test_sha256_digest_is_fixed_lowercase_hex() -> None:
    value = {"message": "你好", "items": [1, True, None]}
    canonical = b'{"items":[1,true,null],"message":"\xe4\xbd\xa0\xe5\xa5\xbd"}'
    expected = "f3565e966f4bd6c53a2c7ac176db760317f2762111c11c9b2db6ecaf0df73e32"

    assert canonical_bytes(value) == canonical
    assert hashlib.sha256(canonical).hexdigest() == expected
    assert sha256_digest(value) == expected
