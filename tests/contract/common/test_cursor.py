from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from importlib.resources import files
from pathlib import Path
from typing import Any, cast

import pytest

import ars.contracts.cursor as cursor_module
from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.cursor import CursorContext, CursorError, decode_cursor, encode_cursor
from ars.contracts.schema import validate_contract

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = json.loads((ROOT / "contracts/common/golden/cursor.json").read_text())
KEY = bytes.fromhex(GOLDEN["key_hex"])
OTHER_KEY = bytes(reversed(range(32)))
DIGEST = "sha256:" + "0123456789abcdef" * 4
GOLDEN_TOKEN = GOLDEN["token"]
MAX_EXTENSION_NAME = "a" * 92 + ".0"
MAX_SORT_FIELDS = 8
LAST_SORT_INDEX = MAX_SORT_FIELDS - 1
EXPECTED_MAX_CANONICAL_BYTES = 12_255
EXPECTED_MAX_TOKEN_LENGTH = 16_384
EXPECTED_MAX_EXTENSION_NAME_LENGTH = 94


def payload():
    return deepcopy(GOLDEN["payload"])


def context():
    return CursorContext(**GOLDEN["expected_context"])


def maximum_payload():
    sort = [
        {
            "name": f"{chr(ord('a') + index)}{'n' * 63}",
            "direction": "desc",
            "nulls": "last",
            "value_type": "string",
            "unique_immutable": index == LAST_SORT_INDEX,
        }
        for index in range(MAX_SORT_FIELDS)
    ]
    return {
        "schema_version": "ars-list-cursor/v1",
        "operation": "o" * 128,
        "sort_version": "s" * 64,
        "filter_digest": DIGEST,
        "tenant_id": "t" * 256,
        "caller_id": "c" * 256,
        "authz_context_hash": DIGEST,
        "snapshot_or_view_digest": DIGEST,
        "expires_at": "2029-12-31T23:59:59.123456789Z",
        "sort": sort,
        "keyset": ["\0" * 192 for _ in range(MAX_SORT_FIELDS)],
        "extensions": [
            [MAX_EXTENSION_NAME, "\0" * 32],
            [MAX_EXTENSION_NAME, "\0" * 32],
        ],
    }


def decode(token, **kwargs):
    options = {
        "expected": context(),
        "now": datetime.fromisoformat(GOLDEN["now"].replace("Z", "+00:00")),
    }
    options.update(kwargs)
    return decode_cursor(token, KEY, **options)


def sign_raw(raw):
    signature = hmac.new(KEY, b"ars-list-cursor/v1\0" + raw, hashlib.sha256).digest()

    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    return f"{encode(raw)}.{encode(signature)}"


def signed(change):
    value = payload()
    change(value)
    return encode_cursor(value, KEY)


def test_fixed_golden_is_byte_stable_and_decodes_real_schema_payload():
    value = payload()
    assert encode_cursor(value, KEY) == GOLDEN_TOKEN
    assert decode(GOLDEN_TOKEN) == value
    assert GOLDEN["domain_separator"] == "ars-list-cursor/v1\0"
    assert "=" not in GOLDEN_TOKEN
    assert GOLDEN_TOKEN.count(".") == 1


def test_packaged_schema_is_identical_to_the_public_contract():
    public_bytes = (ROOT / "contracts/common/list-cursor.schema.json").read_bytes()
    packaged_bytes = files("ars.contracts").joinpath("list-cursor.schema.json").read_bytes()
    assert packaged_bytes == public_bytes
    assert json.loads(packaged_bytes) == json.loads(public_bytes)


def test_cursor_extensions_are_ordered_bounded_pairs():
    value = payload()
    value["extensions"] = [["com.example.retry", "first"], ["com.example.retry", True]]
    token = encode_cursor(value, KEY)
    assert decode(token)["extensions"] == value["extensions"]
    value["extensions"] = [["stack", "denied"]]
    with pytest.raises(CursorError, match="pattern"):
        encode_cursor(value, KEY)
    value["extensions"] = [["com.example.safe", True]]
    value["filter_digest"] += "\n"
    with pytest.raises(CursorError, match="pattern"):
        encode_cursor(value, KEY)


def test_maximum_legal_payload_exactly_fills_the_unified_budget():
    value = maximum_payload()
    schema = json.loads((ROOT / "contracts/common/list-cursor.schema.json").read_text())
    validate_contract(value, schema)
    canonical = canonical_bytes(value)
    assert len(canonical) == EXPECTED_MAX_CANONICAL_BYTES
    assert len(canonical) == cursor_module.MAX_CURSOR_CANONICAL_BYTES
    assert len(MAX_EXTENSION_NAME) == EXPECTED_MAX_EXTENSION_NAME_LENGTH
    token = encode_cursor(value, KEY)
    assert len(token) == EXPECTED_MAX_TOKEN_LENGTH
    assert len(token) == cursor_module.MAX_CURSOR_TOKEN_LENGTH
    expected = replace(
        context(),
        operation=value["operation"],
        sort_version=value["sort_version"],
        tenant_id=value["tenant_id"],
        caller_id=value["caller_id"],
    )
    assert decode(token, expected=expected) == value


@pytest.mark.parametrize(
    ("mutation", "message", "path"),
    [
        (
            lambda value: value.__setitem__("extensions", [[MAX_EXTENSION_NAME, "x" * 20_000]]),
            "invalid cursor payload",
            "$.extensions[0][1]",
        ),
        (
            lambda value: value["extensions"].append([MAX_EXTENSION_NAME, True]),
            "maxItems",
            "$.extensions",
        ),
        (
            lambda value: value["extensions"][0].__setitem__(0, MAX_EXTENSION_NAME + "0"),
            "maxLength",
            "$.extensions[0][0]",
        ),
        (
            lambda value: value["extensions"][0].__setitem__(1, "\0" * 33),
            "invalid cursor payload",
            "$.extensions[0][1]",
        ),
        (
            lambda value: value["extensions"][0].__setitem__(1, {"nested": True}),
            "anyOf",
            "$.extensions[0][1]",
        ),
        (
            lambda value: value["keyset"].__setitem__(0, "\0" * 193),
            "invalid cursor payload",
            "$.keyset[0]",
        ),
        (
            lambda value: value.__setitem__("expires_at", "2029-12-31T23:59:59.1234567890Z"),
            "maxLength",
            "$.expires_at",
        ),
    ],
)
def test_schema_rejects_every_payload_larger_than_the_bounded_representation(
    mutation, message, path
):
    value = maximum_payload()
    mutation(value)
    with pytest.raises(CursorError, match=message) as caught:
        encode_cursor(value, KEY)
    assert path in str(caught.value)


def test_nulls_first_is_outside_the_bounded_v1_sort_contract():
    value = maximum_payload()
    value["sort"][0]["nulls"] = "first"
    with pytest.raises(CursorError, match="enum") as caught:
        encode_cursor(value, KEY)
    assert "$.sort[0].nulls" in str(caught.value)


def test_encode_enforces_its_own_canonical_byte_budget(monkeypatch):
    value = maximum_payload()
    value["extensions"][0][1] += "\0"
    monkeypatch.setattr(cursor_module, "_cursor_schema", lambda: {"type": "object"})
    with pytest.raises(CursorError, match="byte budget"):
        encode_cursor(value, KEY)


def test_golden_is_stable_across_python_processes():
    code = (
        "import json,sys;"
        "from ars.contracts.cursor import encode_cursor;"
        "print(encode_cursor(json.loads(sys.argv[1]), bytes.fromhex(sys.argv[2])))"
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    result = subprocess.run(
        [sys.executable, "-c", code, json.dumps(payload()), GOLDEN["key_hex"]],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == GOLDEN_TOKEN


@pytest.mark.parametrize(
    "field",
    [
        "operation",
        "sort_version",
        "filter_digest",
        "tenant_id",
        "caller_id",
        "authz_context_hash",
        "snapshot_or_view_digest",
    ],
)
def test_every_continuation_context_field_is_enforced(field):
    replacement = "other-v1" if field == "sort_version" else "other"
    if field.endswith("digest") or field == "authz_context_hash":
        replacement = "sha256:" + "f" * 64
    expected = replace(context(), **{field: replacement})
    with pytest.raises(CursorError, match=field):
        decode(GOLDEN_TOKEN, expected=expected)


def test_payload_and_signature_tampering_and_wrong_key_are_rejected():
    raw, signature = GOLDEN_TOKEN.split(".")
    replacement = "A" if raw[10] != "A" else "B"
    changed_payload = raw[:10] + replacement + raw[11:] + "." + signature
    with pytest.raises(CursorError, match="signature"):
        decode(changed_payload)
    replacement = "A" if signature[-1] != "A" else "B"
    with pytest.raises(CursorError, match="signature"):
        decode(raw + "." + signature[:-1] + replacement)
    with pytest.raises(CursorError, match="signature"):
        decode_cursor(
            GOLDEN_TOKEN, OTHER_KEY, expected=context(), now=datetime(2029, 1, 1, tzinfo=UTC)
        )


def test_nonzero_base64url_pad_bits_are_rejected_as_token_tampering():
    raw, signature = GOLDEN_TOKEN.split(".")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(signature[-1])
    changed = alphabet[last ^ 1]
    with pytest.raises(CursorError, match="canonical"):
        decode(raw + "." + signature[:-1] + changed)


def test_context_tampering_with_valid_signature_is_still_rejected():
    token = signed(lambda value: value.__setitem__("tenant_id", "tenant-b"))
    with pytest.raises(CursorError, match="tenant_id"):
        decode(token)


def test_expiry_is_strict_and_requires_aware_current_time():
    expired = payload()
    expired["expires_at"] = "2029-01-01T00:00:00Z"
    token = encode_cursor(expired, KEY)
    with pytest.raises(CursorError, match="expired"):
        decode(token, now=datetime(2029, 1, 1, tzinfo=UTC))
    with pytest.raises(CursorError, match="timezone-aware"):
        decode(GOLDEN_TOKEN, now=datetime(2029, 1, 1))
    with pytest.raises(CursorError, match="timezone-aware"):
        decode(GOLDEN_TOKEN, now="2029-01-01T00:00:00Z")
    offset_now = datetime(2029, 1, 1, 7, 30, tzinfo=timezone(timedelta(hours=8)))
    assert decode(GOLDEN_TOKEN, now=offset_now)["operation"] == "knowledge.list"


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.__setitem__("keyset", ["2029-01-01T00:00:00Z"]),
        lambda value: value["sort"].__setitem__(1, value["sort"][0]),
        lambda value: value["sort"][0].__setitem__("unique_immutable", True),
        lambda value: value["sort"][1].__setitem__("unique_immutable", False),
        lambda value: value["sort"][1].__setitem__("value_type", "integer"),
        lambda value: value["sort"][1].__setitem__("nulls", "first"),
        lambda value: value["keyset"].__setitem__(1, None),
        lambda value: value["keyset"].__setitem__(1, ""),
        lambda value: value["keyset"].__setitem__(0, 4),
    ],
)
def test_keyset_and_unique_tail_integrity_are_enforced(change):
    with pytest.raises(CursorError):
        encode_cursor(signed_value(change), KEY)


def signed_value(change):
    value = deepcopy(payload())
    change(value)
    return value


def test_integer_and_null_keyset_values_follow_declared_types():
    value = payload()
    value["sort"][0]["value_type"] = "integer"
    value["keyset"][0] = None
    token = encode_cursor(value, KEY)
    assert decode(token)["keyset"] == [None, "doc-008"]
    expected = 42
    value["keyset"][0] = expected
    assert decode(encode_cursor(value, KEY))["keyset"][0] == expected
    value["keyset"][0] = True
    with pytest.raises(CursorError):
        encode_cursor(value, KEY)
    value["keyset"][0] = "42"
    with pytest.raises(CursorError, match="integer"):
        encode_cursor(value, KEY)


def test_schema_invalid_payload_and_non_object_are_rejected():
    with pytest.raises(CursorError, match="payload"):
        encode_cursor({}, KEY)
    with pytest.raises(CursorError, match="object"):
        encode_cursor(cast(Any, []), KEY)
    with pytest.raises(CursorError, match="object"):
        decode(sign_raw(b"[]"))
    invalid = payload()
    del invalid["operation"]
    with pytest.raises(CursorError, match="operation"):
        decode(sign_raw(json.dumps(invalid, sort_keys=True, separators=(",", ":")).encode()))


def test_noncanonical_and_invalid_json_payloads_are_rejected_even_with_valid_hmac():
    raw = json.dumps(payload(), sort_keys=True).encode()
    with pytest.raises(CursorError, match="canonical"):
        decode(sign_raw(raw))
    with pytest.raises(CursorError, match="JSON"):
        decode(sign_raw(b"not-json"))


@pytest.mark.parametrize(
    "token",
    ["", ".", "abc", "a.b.c", "e30=.AAAA", "!!!.AAAA", "a.a", "e30.A"],
)
def test_malformed_token_syntax_is_rejected(token):
    with pytest.raises(CursorError):
        decode(token)


def test_token_length_key_type_and_expected_context_are_checked():
    with pytest.raises(CursorError, match="length"):
        decode("x" * 16385)
    with pytest.raises(CursorError, match="length"):
        decode(None)
    with pytest.raises(CursorError, match="32 bytes"):
        encode_cursor(payload(), b"short")
    with pytest.raises(CursorError, match="32 bytes"):
        decode_cursor(
            GOLDEN_TOKEN,
            cast(Any, "x" * 32),
            expected=context(),
            now=datetime(2029, 1, 1, tzinfo=UTC),
        )
    with pytest.raises(CursorError, match="CursorContext"):
        decode(GOLDEN_TOKEN, expected={})


def test_corrupt_schema_artifact_fails_closed(monkeypatch):
    cursor_module._cursor_schema.cache_clear()
    monkeypatch.setattr(cursor_module.json, "loads", lambda _: [])
    with pytest.raises(CursorError, match="schema"):
        cursor_module._cursor_schema()
    cursor_module._cursor_schema.cache_clear()
