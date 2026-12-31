"""D05H-S06 门禁：memory 域内 RFC8785 canonicalizer 正确性、拒绝边界与权限。"""

from __future__ import annotations

import asyncio
import json
import math
import random
import struct
from typing import Any

import asyncpg
import pytest
from memory.manual.runtime import DATABASE, LOCAL_PASSWORD, MemoryPostgres

from ars.contracts.canonicalization import canonical_bytes

pytestmark = pytest.mark.asyncio

ONE_MIB = 1_048_576

RFC_NUMBER_SAMPLES = (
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
)
RFC_BITS = tuple(bits for bits, _ in RFC_NUMBER_SAMPLES)
RFC_VALUE = {
    "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27],
    "string": '€$\u000f\nA\'B"\\"/',
    "literals": [None, True, False],
}
RFC_EXPECTED = (
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,'
    '0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\"/"}'
).encode()
UTF16_VALUE = {
    "€": "Euro Sign",
    "\r": "Carriage Return",
    "דּ": "Hebrew Letter Dalet With Dagesh",
    "1": "One",
    "😀": "Emoji: Grinning Face",
    "\x80": "Control",
    "ö": "Latin Small Letter O With Diaeresis",
}
UTF16_EXPECTED = (
    '{"\\r":"Carriage Return","1":"One","\x80":"Control",'
    '"ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign",'
    '"😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}'
).encode()
SCALAR_VECTORS = (
    ("null", b"null"),
    ("0", b"0"),
    ("-1", b"-1"),
    ("9007199254740992", b"9007199254740992"),
    ("295147905179352825856", b"295147905179352830000"),
    ("295147905179352830000", b"295147905179352830000"),
    ("-295147905179352825856", b"-295147905179352830000"),
    ("-295147905179352830000", b"-295147905179352830000"),
    ("1.0", b"1"),
    ("100.0", b"100"),
    ("0.1", b"0.1"),
    ("1e20", b"100000000000000000000"),
    ("1e21", b"1e+21"),
    ("1e23", b"1e+23"),
    ("1e-6", b"0.000001"),
    ("1e-7", b"1e-7"),
    ("-0", b"0"),
    ('{"value":295147905179352825856}', b'{"value":295147905179352830000}'),
    ('{"value":295147905179352830000}', b'{"value":295147905179352830000}'),
)
FUNCTION_SIGNATURES = {
    "jcs_canonical": "source text",
    "jcs_canonical_codepoint": "codepoint integer",
    "jcs_format_digits": "digits text, n integer, sign text",
    "jcs_number_from_float": "value double precision",
    "jcs_parse_json_document": "source text",
    "jcs_parse_json_string": "source bytea, start_position integer, for_key boolean",
    "jcs_parse_json_value": "source bytea, start_position integer, depth integer",
    "jcs_skip_json_whitespace": "source bytea, start_position integer",
    "jcs_utf16be": "value text",
    "jcs_utf8_codepoint": "codepoint integer",
    "jcs_validate_integer": "float_value double precision, original_text text",
}


def _from_bits(bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(bits))[0]


def _golden_values(total: int = 10_000) -> list[float]:
    values = [_from_bits(bits) for bits in RFC_BITS]
    values.extend([0.0, -0.0, 1e20, 1e21, 1e-6, 1e-7, 333333333.33333329])
    rng = random.Random(0xF05)
    while len(values) < total:
        value = _from_bits(rng.getrandbits(64).to_bytes(8, "big").hex())
        if math.isfinite(value):
            values.append(value)
    return values


def _string_vectors() -> list[tuple[str, bytes]]:
    controls = "".join(chr(code) for code in range(0x20))
    upper_controls = "".join(f"\\u{code:04X}" for code in range(0x20))
    decoded_cases: list[tuple[str, object]] = [
        ('{"é":1,"e\\u0301":2}', {"é": 1, "e\u0301": 2}),
        ('{"v":"\\u0000"}', {"v": "\x00"}),
        ('{"v":"\\\\u0000"}', {"v": "\\u0000"}),
        ('{"v":"\\b\\f\\n\\r\\t"}', {"v": "\b\f\n\r\t"}),
        ('{"v":"' + upper_controls + '"}', {"v": controls}),
        ('{"v":"a\\"b\\\\c\\/d"}', {"v": 'a"b\\c/d'}),
        ('{"v":"\\u2028😀"}', {"v": "\u2028😀"}),
        ('{"v":"\\ud83d\\ude00"}', {"v": "😀"}),
        ('{"\\ud83d\\ude00":1}', {"😀": 1}),
        ('{"\\u0000":1}', {"\x00": 1}),
        (
            '{ "a" : [ 1 , 2 ] , "b" : "  internal  space " }',
            {"a": [1, 2], "b": "  internal  space "},
        ),
        ("[3,1,2]", [3, 1, 2]),
    ]
    return [(source, canonical_bytes(value)) for source, value in decoded_cases]


def _vector_cases() -> list[tuple[str, bytes]]:
    cases = _string_vectors()
    cases.extend(SCALAR_VECTORS)
    cases.append((json.dumps(RFC_VALUE, ensure_ascii=False, indent=1), RFC_EXPECTED))
    cases.append((json.dumps(UTF16_VALUE, ensure_ascii=False), UTF16_EXPECTED))
    cases.extend(
        (json.dumps(_from_bits(bits)), expected.encode()) for bits, expected in RFC_NUMBER_SAMPLES
    )
    cases.extend((json.dumps(value), canonical_bytes(value)) for value in _golden_values())
    return cases


async def _connect(postgres: MemoryPostgres, user: str) -> Any:
    url = f"postgresql://{user}:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{DATABASE}"
    return await asyncpg.connect(url)


async def _canonical_batch(connection: Any, sources: list[str]) -> list[bytes]:
    rows = await connection.fetch(
        "SELECT memory.jcs_canonical(t.source) AS jcs "
        "FROM unnest($1::text[]) WITH ORDINALITY AS t(source, ord) ORDER BY t.ord",
        sources,
    )
    return [row["jcs"] for row in rows]


async def _expect_sqlstate(connection: Any, sql: str, args: tuple[Any, ...], expected: str) -> None:
    with pytest.raises(asyncpg.PostgresError) as error:
        await connection.fetchval(sql, *args)
    assert getattr(error.value, "sqlstate", None) == expected, (sql, args, str(error.value))


async def test_database_jcs_matches_independent_python_for_rfc8785_vectors(
    memory_postgres: MemoryPostgres,
) -> None:
    connection = await _connect(memory_postgres, "memory_migrator")
    try:
        assert await connection.fetchval("SHOW server_encoding") == "UTF8"
        vectors = _vector_cases()
        actual = await _canonical_batch(connection, [source for source, _ in vectors])
        assert len(actual) == len(vectors)
        for (source, expected), got in zip(vectors, actual, strict=True):
            assert isinstance(got, bytes) and got.decode("utf-8") == expected.decode("utf-8")
            assert got == expected, (source, got, expected)
        assert await connection.fetchval("SELECT memory.jcs_canonical($1::text)", "{}") == b"{}"
        kinds = await connection.fetch(
            "SELECT (memory.jcs_parse_json_document(t.source)).kind AS kind "
            "FROM unnest($1::text[]) WITH ORDINALITY AS t(source, ord) ORDER BY t.ord",
            ["{}", "[]", '"text"', "true", "null", "1"],
        )
        assert [row["kind"] for row in kinds] == [
            "object",
            "array",
            "string",
            "boolean",
            "null",
            "number",
        ]
    finally:
        await connection.close()


def _rejected_sources() -> tuple[str, ...]:
    return (
        '{"a":1,"a":2}',
        '{"a":1,"\\u0061":2}',
        '{"\\u0061":1,"a":2}',
        '{"outer":{"value":1,"value":2}}',
        '{"😀":1,"\\ud83d\\ude00":2}',
        '{"\\u0000":1,"\\u0000":2}',
        '{"value":"\\ud800"}',
        '{"value":"\\udc00"}',
        '{"value":"\\ud800\\u0041"}',
        '{"\\ud800":1}',
        '{"value":"\\ud800\\ud800"}',
        '{"value":"' + chr(1) + '"}',
        '"\\u€é"',
        '{"value":"\\u12€"}',
        '{"value":"\\ud800\\u€x"}',
        "t😀",
        "f😀",
        "n😀",
        '{"value":',
        '{"v":"\\x"}',
        "{} {}",
        '{"v":"unterminated}',
        "",
        '{"value":01}',
    )


async def test_database_jcs_rejects_duplicate_escaped_keys_lone_surrogates_invalid_utf8_nonfinite_and_over_size(  # noqa: E501 - brief-mandated test name
    memory_postgres: MemoryPostgres,
) -> None:
    connection = await _connect(memory_postgres, "memory_migrator")
    try:
        for source in _rejected_sources():
            await _expect_sqlstate(
                connection, "SELECT memory.jcs_canonical($1::text)", (source,), "22023"
            )
        for raw in (b'"\xff"', b'{"\xc3\x28":1}', b'"\xed\xa0\x80"'):
            await _expect_sqlstate(
                connection,
                "SELECT (memory.jcs_parse_json_value($1::bytea, 0, 0)).kind",
                (raw,),
                "22021",
            )
        for source in (
            "NaN",
            "Infinity",
            "-Infinity",
            "1e9999",
            "9007199254740993",
            "-295147905179352829999",
            "295147905179352825857",
            "1" + "0" * 400,
        ):
            await _expect_sqlstate(
                connection, "SELECT memory.jcs_canonical($1::text)", (source,), "22023"
            )
        for literal in ("NaN", "Infinity", "-Infinity"):
            await _expect_sqlstate(
                connection,
                f"SELECT memory.jcs_number_from_float('{literal}'::float8)",
                (),
                "22023",
            )
        await _expect_sqlstate(connection, "SELECT memory.jcs_canonical(NULL::text)", (), "22023")
        await _expect_sqlstate(
            connection, "SELECT memory.jcs_parse_json_document(NULL::text)", (), "22023"
        )
        await _expect_sqlstate(
            connection, "SELECT memory.jcs_canonical($1::text)", ("x" * (ONE_MIB + 1),), "54000"
        )
    finally:
        await connection.close()


async def test_database_jcs_is_bounded_at_1_mib_and_rejects_depth_65(
    memory_postgres: MemoryPostgres,
) -> None:
    connection = await _connect(memory_postgres, "memory_migrator")
    try:
        assert await connection.fetchval("SHOW server_encoding") == "UTF8"
        wrapper = '{"message":""}'
        exact = '{"message":"' + "x" * (ONE_MIB - len(wrapper)) + '"}'
        exact_bytes = exact.encode("utf-8")
        assert len(exact_bytes) == ONE_MIB
        actual = await asyncio.wait_for(
            connection.fetchval("SELECT memory.jcs_canonical($1::text)", exact), timeout=10
        )
        assert actual == exact_bytes
        await _expect_sqlstate(
            connection, "SELECT memory.jcs_canonical($1::text)", (exact + "x",), "54000"
        )
        huge_source = "[" + ",".join(["1e20"] * 50_000) + "]"
        await asyncio.wait_for(
            _expect_sqlstate(
                connection, "SELECT memory.jcs_canonical($1::text)", (huge_source,), "54000"
            ),
            timeout=60,
        )
        deep_ok = '{"value":' + "[" * 63 + "0" + "]" * 63 + "}"
        deep_bad = '{"value":' + "[" * 64 + "0" + "]" * 64 + "}"
        deep_actual = await connection.fetchval("SELECT memory.jcs_canonical($1::text)", deep_ok)
        assert deep_actual == deep_ok.encode("utf-8")
        tiny_members = "[" + ",".join(["0"] * 500_000) + "]"
        array_bounded = await asyncio.wait_for(
            connection.fetchval("SELECT memory.jcs_canonical($1::text)", tiny_members), timeout=10
        )
        assert array_bounded == tiny_members.encode("utf-8")
        many_keys = "{" + ",".join(f'"k{index:06d}":0' for index in range(60_000)) + "}"
        object_bounded = await asyncio.wait_for(
            connection.fetchval("SELECT memory.jcs_canonical($1::text)", many_keys), timeout=10
        )
        assert object_bounded == many_keys.encode("utf-8")
        dense_element = canonical_bytes(0.12345678901234567).decode()
        dense_numbers = "[" + ",".join(["0.12345678901234567"] * 40_000) + "]"
        numbers_bounded = await asyncio.wait_for(
            connection.fetchval("SELECT memory.jcs_canonical($1::text)", dense_numbers), timeout=10
        )
        assert numbers_bounded == ("[" + ",".join([dense_element] * 40_000) + "]").encode()
        await _expect_sqlstate(
            connection, "SELECT memory.jcs_canonical($1::text)", (deep_bad,), "54000"
        )
    finally:
        await connection.close()


async def _assert_function_catalog(connection: Any) -> None:
    rows = await connection.fetch(
        "SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args, "
        "p.prosecdef, p.provolatile::text AS volatility, pg_get_userbyid(p.proowner) AS owner, "
        "p.proconfig, "
        "has_function_privilege('memory_app', p.oid, 'EXECUTE') AS app_execute, "
        "has_function_privilege('memory_migrator', p.oid, 'EXECUTE') AS owner_execute "
        "FROM pg_proc p WHERE p.pronamespace = 'memory'::regnamespace "
        "AND p.proname ~ '^jcs_' ORDER BY p.proname"
    )
    assert {row["proname"]: row["args"] for row in rows} == FUNCTION_SIGNATURES
    for row in rows:
        name = row["proname"]
        assert row["prosecdef"] is False, name
        assert row["volatility"] == "i", name
        assert row["owner"] == "memory_migrator", name
        assert row["app_execute"] is False, name
        assert row["owner_execute"] is True, name
        config = list(row["proconfig"] or [])
        assert any(item.startswith("search_path=") for item in config), name
        if name == "jcs_number_from_float":
            assert "extra_float_digits=1" in config
        else:
            assert not any("extra_float_digits" in item for item in config), name
    for statement in (
        "SELECT has_type_privilege('memory_app', 'memory.jcs_value_result', 'USAGE')",
        "SELECT has_type_privilege('memory_app', 'memory.jcs_string_result', 'USAGE')",
    ):
        assert await connection.fetchval(statement) is False, statement
    owner_usage = await connection.fetchval(
        "SELECT has_type_privilege('memory_migrator', 'memory.jcs_value_result', 'USAGE')"
    )
    assert owner_usage is True


async def test_memory_app_cannot_directly_execute_internal_parser_functions(
    memory_postgres: MemoryPostgres,
) -> None:
    admin = await _connect(memory_postgres, "ars_admin")
    try:
        await _assert_function_catalog(admin)
    finally:
        await admin.close()
    app = await _connect(memory_postgres, "memory_app")
    try:
        for sql in (
            "SELECT memory.jcs_canonical('{}')",
            "SELECT memory.jcs_number_from_float(1.0::float8)",
            "SELECT (memory.jcs_parse_json_document('{}')).kind",
        ):
            with pytest.raises(asyncpg.PostgresError) as error:
                await app.fetchval(sql)
            assert getattr(error.value, "sqlstate", None) == "42501", sql
        assert await app.fetchval("SELECT memory.is_digest('sha256:' || repeat('a', 64))") is True
    finally:
        await app.close()


async def test_database_jcs_utf16be_matches_key_order_bytes_and_bounds_large_keys(
    memory_postgres: MemoryPostgres,
) -> None:
    connection = await _connect(memory_postgres, "memory_migrator")
    try:
        vectors = {
            "": b"",
            "A": b"\x00A",
            "\x80": b"\x00\x80",
            "ö": b"\x00\xf6",
            "€": b"\x20\xac",
            "דּ": b"\xfb\x33",
            "😀": b"\xd8\x3d\xde\x00",
            "a😀é€\x7f": b"\x00a\xd8\x3d\xde\x00\x00\xe9\x20\xac\x00\x7f",
        }
        rows = await connection.fetch(
            "SELECT memory.jcs_utf16be(t.source) AS key "
            "FROM unnest($1::text[]) WITH ORDINALITY AS t(source, ord) ORDER BY t.ord",
            list(vectors),
        )
        assert [row["key"] for row in rows] == [vectors[source] for source in vectors]
        assert await connection.fetchval("SELECT memory.jcs_utf16be(NULL::text)") is None
        for source in (
            '{"' + "a" * 1_000_000 + '":0}',
            '{"' + "é" * 500_000 + '":0}',
            '{"' + "😀" * 250_000 + '":0}',
        ):
            bounded = await asyncio.wait_for(
                connection.fetchval("SELECT memory.jcs_canonical($1::text)", source), timeout=10
            )
            assert bounded == source.encode("utf-8")
    finally:
        await connection.close()
