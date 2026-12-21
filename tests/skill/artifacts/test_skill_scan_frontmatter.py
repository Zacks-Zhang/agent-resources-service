from __future__ import annotations

from dataclasses import FrozenInstanceError
from types import MappingProxyType
from typing import Any, cast

import pytest

from ars.domains.skill import artifact_errors
from ars.domains.skill import scan_frontmatter as fm

Bad = artifact_errors.InvalidRequest
SEP = "\x1f"


def _docs(data: str) -> list[str]:
    return [f"---\n{value}\n---\n" for value in data.split(SEP)]


def _bad_groups() -> list[tuple[str, str]]:
    blob = (
        "malformed_frontmatter\x1e"
        'name demo\x1fname: "unterminated\x1f name: demo\x1f\tname: demo\x1fname\x1f'
        "name:demo\x1fname : demo\x1fbad key: demo\x1fname: 'unterminated\x1fname:   \x1f"
        "name: demo\n  child: value\x1eduplicate_frontmatter_key\x1e"
        "name: first\nname: second\x1fmetadata:\n  e\u0301: first\n  \u00e9: second"
        "\x1eunsupported_frontmatter_syntax\x1e"
        "name: &anchor demo\x1fname: *alias\x1fname: !tag demo\x1fname: |\n  block\x1f"
        "metadata:\n  nested:\n    value: deep\x1fname: x\n\nother: y\x1f"
        "metadata:\n    deep: value\x1fmetadata:\n  child:\x1fvalue: x # comment\x1f"
        "value: x: y\x1fvalue: foo:\x1fvalue: `literal\x1fvalue: ,literal\x1f"
        "value: ]literal\x1fvalue: }literal\x1eunsupported_frontmatter_type\x1e"
        "value: true\x1fvalue: False\x1fvalue: null\x1fvalue: ~\x1fvalue: yes\x1fvalue: No\x1f"
        "value: ON\x1fvalue: off\x1fvalue: 123\x1fvalue: 1.5\x1fvalue: 0xFF\x1fvalue: 0o17\x1f"
        "value: 0b101\x1fvalue: 1:20\x1fvalue: .nan\x1fvalue: +.NaN\x1fvalue: -.inf\x1f"
        "value: 2026-01-01\x1fvalue: [a, b]\x1fvalue: {a: b}\x1eunsupported_frontmatter_type\x1e"
        "true: value\x1f1: value\x1f2026-01-01: value\x1fmetadata:\n  true: value\x1f"
        "metadata:\n  1: value\x1fmetadata:\n  2026-01-01: value\x1fmetadata: value\x1fname:"
    )
    parts = blob.split("\x1e")
    return list(zip(parts[::2], parts[1::2], strict=True))


def _reject(source: str | bytes, reason: str) -> Bad:
    with pytest.raises(Bad) as captured:
        fm.normalize_frontmatter(source)
    error = captured.value
    assert error.code == "invalid_request" and error.details["field"] == "frontmatter"
    assert error.details["reason"] == reason
    return error


def _reject_model(fields: object, reason: str, body: object = "") -> None:
    with pytest.raises(Bad) as captured:
        fm.NormalizedFrontmatter(cast(Any, fields), cast(Any, body))
    assert captured.value.details["reason"] == reason


def test_frontmatter_all_has_exact_static_order() -> None:
    assert fm.__all__ == [
        "MAX_FRONTMATTER_BYTES",
        "MAX_FRONTMATTER_FIELDS",
        "MAX_FRONTMATTER_VALUE_CHARS",
        "NormalizedFrontmatter",
        "normalize_frontmatter",
    ]


def test_frontmatter_star_import_exposes_core_api() -> None:
    namespace: dict[str, object] = {}
    exec("from ars.domains.skill.scan_frontmatter import *", namespace)
    assert {"NormalizedFrontmatter", "normalize_frontmatter"} <= namespace.keys()


def test_direct_and_raw_frontmatter_reject_delimiter_keys() -> None:
    for key in ("---", "---foo"):
        _reject_model({key: "value"}, "malformed_frontmatter")
        _reject(f"---\n{key}: value\n---\n", "malformed_frontmatter")
    legal = fm.NormalizedFrontmatter(cast(Any, {"-": "value", "--": "value"}), "")
    assert fm.normalize_frontmatter(legal.render()) == legal


def test_direct_and_raw_frontmatter_reject_empty_keys() -> None:
    for fields in ({"": "value"}, {"metadata": {"": "value"}}):
        _reject_model(fields, "malformed_frontmatter")
    for source in ("---\n: value\n---\n", "---\nmetadata:\n  : value\n---\n"):
        _reject(source, "malformed_frontmatter")
    legal = fm.NormalizedFrontmatter(
        cast(Any, {"name": "demo", "metadata": {"author": "example"}}), ""
    )
    assert fm.normalize_frontmatter(legal.render()) == legal
    nested = fm.NormalizedFrontmatter(cast(Any, {"metadata": {"---foo": "value"}}), "")
    assert fm.normalize_frontmatter(nested.render()) == nested


def test_normalization_is_an_immutable_idempotent_fixed_point() -> None:
    source = (
        "---\ndescription: 'Use: safely'\nname: demo\nlicense: \"Apache-2.0\"\n"
        'metadata:\n  version: "1.0"\n  author: example\n---\n# Instructions\n'
    )
    equivalent = source.replace("'Use: safely'", '"Use: safely"').replace("demo", '"demo"')
    document = fm.normalize_frontmatter(source)
    assert list(document.fields) == ["description", "name", "license", "metadata"]
    assert list(document.fields.values()) == [
        "Use: safely",
        "demo",
        "Apache-2.0",
        {"version": "1.0", "author": "example"},
    ]
    metadata = cast(MappingProxyType[str, str], document.fields["metadata"])
    assert isinstance(metadata, MappingProxyType) and list(metadata) == ["version", "author"]
    assert document.body == "# Instructions\n" and document == fm.normalize_frontmatter(equivalent)
    rendered = document.render()
    assert rendered == fm.normalize_frontmatter(equivalent).render()
    assert fm.normalize_frontmatter(rendered) == document
    assert fm.normalize_frontmatter(rendered).render() == rendered
    with pytest.raises(FrozenInstanceError):
        cast(Any, document).body = "changed"
    with pytest.raises(TypeError):
        cast(Any, metadata)["author"] = "changed"


def test_frontmatter_rejects_malformed_unsafe_and_ambiguous_input() -> None:
    for source, reason in (
        ("name: demo\n", "frontmatter_missing"),
        ("---\nname: demo\n", "frontmatter_missing"),
        ("--- extra\nname: demo\n---\n", "malformed_frontmatter"),
        (" ---\nname: demo\n---\n", "malformed_frontmatter"),
        ("---\n---\nbody", "malformed_frontmatter"),
        ("---\nname: demo\n--- trailing", "malformed_frontmatter"),
    ):
        _reject(source, reason)
    for reason, data in _bad_groups():
        for source in _docs(data):
            _reject(source, reason)
    normalized = fm.normalize_frontmatter("---\nmetadata:\n  e\u0301: first\n---\n")
    assert normalized.fields["metadata"] == {"\u00e9": "first"}
    _reject(b"---\nname: \xff\n---\n", "frontmatter_invalid_utf8")
    _reject("---\nname: \ud800\n---\n", "frontmatter_invalid_unicode")
    _reject('---\nname: "\\ud800"\n---\n', "frontmatter_invalid_unicode")
    invalid = _docs('name: a\x00b\x1fname: a\u202eb\x1fname: "a\\u0001b"\x1fname: "a\\u202eb"')
    for source in invalid:
        _reject(source, "frontmatter_invalid_character")


def test_frontmatter_enforces_budgets_and_safe_plain_forms() -> None:
    value = "x" * fm.MAX_FRONTMATTER_VALUE_CHARS
    assert fm.normalize_frontmatter(f"---\nvalue: {value}\n---\n").fields["value"] == value
    error = _reject(f"---\nvalue: {value}x\n---\n", "frontmatter_value_too_large")
    assert error.details["limit"] == fm.MAX_FRONTMATTER_VALUE_CHARS
    fields = "".join(f"k{i}: value\n" for i in range(fm.MAX_FRONTMATTER_FIELDS))
    assert len(fm.normalize_frontmatter(f"---\n{fields}---\n").fields) == fm.MAX_FRONTMATTER_FIELDS
    error = _reject(f"---\n{fields}extra: value\n---\n", "frontmatter_too_many_fields")
    assert error.details["limit"] == fm.MAX_FRONTMATTER_FIELDS
    oversized = f"---\nname: {'x' * (fm.MAX_FRONTMATTER_BYTES + 1)}\n!invalid: [\n---\n"
    error = _reject(oversized, "frontmatter_too_large")
    assert error.details["limit"] == fm.MAX_FRONTMATTER_BYTES
    escaped = {f"k{i}": "\\" * 1000 for i in range(4)}
    source = "---\n" + "".join(f"{key}: {value}\n" for key, value in escaped.items()) + "---\n"
    error = _reject(source, "frontmatter_too_large")
    assert len(source.encode()) <= fm.MAX_FRONTMATTER_BYTES < error.details["actual"]
    body = "x" * (fm.MAX_FRONTMATTER_BYTES * 2)
    assert fm.normalize_frontmatter(f"---\nname: demo\n---\n{body}").body == body
    for accepted in (
        "-foo",
        "?foo",
        "https://example.test/a",
        "Bash(git:*)",
    ):
        document = fm.normalize_frontmatter(f"---\nvalue: {accepted}\n---\n")
        assert document.fields["value"] == accepted
        assert fm.normalize_frontmatter(document.render()) == document


@pytest.mark.parametrize("value", ("yes|no", "true|false", "no|on"))
def test_plain_scalar_does_not_treat_substrings_as_implicit_types(value: str) -> None:
    document = fm.normalize_frontmatter(f"---\nvalue: {value}\n---\n")
    assert document.fields["value"] == value
    assert fm.normalize_frontmatter(document.render()) == document


@pytest.mark.parametrize("value", ("%foo", "-", "?"))
def test_raw_plain_scalar_rejects_reserved_indicators(value: str) -> None:
    _reject(f"---\nvalue: {value}\n---\n", "unsupported_frontmatter_syntax")


def test_direct_model_values_are_canonicalized_before_normalization() -> None:
    for value in ("%foo", "-", "?"):
        document = fm.NormalizedFrontmatter(cast(Any, {"value": value}), "")
        assert document.fields["value"] == value
        assert f'value: "{value}"' in document.render()
        assert fm.normalize_frontmatter(document.render()) == document


def test_direct_model_validates_freezes_and_rejects_invalid_input() -> None:
    raw = {"metadata": {"author": "example"}, "name": "demo"}
    document = fm.NormalizedFrontmatter(cast(Any, raw), "# Body\n")
    metadata = cast(MappingProxyType[str, str], document.fields["metadata"])
    assert document.fields == raw and isinstance(document.fields, MappingProxyType)
    assert isinstance(metadata, MappingProxyType) and document.render().endswith("---\n# Body\n")
    raw["name"] = "changed"
    assert document.fields["name"] == "demo"
    with pytest.raises(TypeError):
        cast(Any, metadata)["author"] = "changed"
    for fields in ([], {}, {1: "value"}, {"bad key": "value"}):
        _reject_model(fields, "malformed_frontmatter")
    for fields in ({"metadata": "value"}, {"name": 1}):
        _reject_model(fields, "unsupported_frontmatter_type")
    _reject_model({"other": {"child": "value"}}, "unsupported_frontmatter_syntax")
    _reject_model({"name": "\ud800"}, "frontmatter_invalid_unicode")
    _reject_model({"name": "\u202e"}, "frontmatter_invalid_character")
    _reject_model({"e\u0301": "first", "\u00e9": "second"}, "duplicate_frontmatter_key")
    _reject_model({"metadata": {"e\u0301": "a", "\u00e9": "b"}}, "duplicate_frontmatter_key")
    many = {f"k{i}": "value" for i in range(fm.MAX_FRONTMATTER_FIELDS + 1)}
    _reject_model(many, "frontmatter_too_many_fields")
    _reject_model({"name": "demo"}, "malformed_frontmatter", b"bytes")
    _reject_model({"name": "demo"}, "frontmatter_invalid_unicode", "\ud800")
