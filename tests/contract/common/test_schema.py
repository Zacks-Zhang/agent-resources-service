from __future__ import annotations

import math
from copy import deepcopy
from typing import Any

import pytest

from ars.contracts.schema import (
    ContractSchemaError,
    ContractValidationError,
    validate_contract,
    validate_schema_definition,
)


def assert_valid(instance, schema):
    assert validate_contract(instance, schema) is None


def assert_invalid(instance, schema, path=None):
    with pytest.raises(ContractValidationError) as caught:
        validate_contract(instance, schema)
    if path is not None:
        assert caught.value.path == path
        assert str(caught.value).startswith(path)


def assert_schema_error(schema, path=None):
    with pytest.raises(ContractSchemaError) as caught:
        validate_contract(None, schema)
    if path is not None:
        assert caught.value.path == path
        assert str(caught.value).startswith(path)


@pytest.mark.parametrize("schema", [{}, {"title": "annotation only"}, {"description": "x"}])
def test_empty_or_annotation_contract_is_rejected(schema):
    assert_schema_error(schema, "$")


def test_root_must_be_an_object_schema():
    assert_schema_error(True, "$")


def test_boolean_subschemas_and_invalid_subschema():
    assert_valid("anything", {"type": "string", "allOf": [True]})
    assert_invalid("anything", {"type": "string", "allOf": [False]}, "$")
    assert_schema_error({"type": "string", "allOf": [3]}, "$/allOf/0")


def test_local_ref_and_instance_path():
    schema = {
        "$defs": {"name": {"type": "string", "minLength": 2}},
        "type": "object",
        "properties": {"user": {"$ref": "#/$defs/name"}},
    }
    assert_valid({"user": "Ada"}, schema)
    assert_invalid({"user": "A"}, schema, "$.user")


def test_ref_supports_json_pointer_escaping():
    schema = {
        "$defs": {"a/b": {"const": 1}, "a~b": {"const": 2}},
        "allOf": [{"$ref": "#/$defs/a~1b"}, {"$ref": "#/$defs/a~0b"}],
    }
    assert_invalid(1, schema)


@pytest.mark.parametrize("ref", ["https://example.com/schema", 3])
def test_external_or_malformed_ref_is_rejected(ref):
    assert_schema_error({"$ref": ref})


def test_unknown_ref_is_rejected():
    assert_schema_error({"$ref": "#/$defs/missing"})
    assert_schema_error({"$ref": "#/$defs/missing/value", "$defs": {"present": []}})


def test_nonprogressing_ref_cycle_is_rejected():
    schema = {
        "$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}},
        "$ref": "#/$defs/a",
    }
    assert_schema_error(schema)


def test_recursive_ref_can_progress_through_instance():
    node = {
        "type": "object",
        "properties": {"next": {"anyOf": [{"type": "null"}, {"$ref": "#/$defs/node"}]}},
    }
    schema = {"$defs": {"node": node}, "$ref": "#/$defs/node"}
    assert_valid({"next": {"next": None}}, schema)


def test_schema_depth_is_bounded():
    schema = {"type": "string"}
    for _ in range(70):
        schema = {"allOf": [schema]}
    assert_schema_error(schema)


@pytest.mark.parametrize(
    ("expected", "valid", "invalid"),
    [
        ("object", {}, []),
        ("array", [], {}),
        ("string", "x", 1),
        ("boolean", True, 1),
        ("null", None, False),
        ("integer", 3, 3.5),
        ("number", 3.5, "3.5"),
    ],
)
def test_json_types(expected, valid, invalid):
    schema = {"type": expected}
    assert_valid(valid, schema)
    assert_invalid(invalid, schema)


def test_bool_is_never_integer_or_number():
    assert_invalid(True, {"type": "integer"})
    assert_invalid(False, {"type": "number"})
    assert_valid(3.0, {"type": "integer"})
    assert_invalid(math.nan, {"type": "integer"})
    assert_invalid(math.inf, {"type": "integer"})


def test_type_union_and_invalid_declarations():
    assert_valid(None, {"type": ["string", "null"]})
    assert_invalid(1, {"type": ["string", "null"]})
    assert_schema_error({"type": "mystery"})
    assert_schema_error({"type": []})
    assert_schema_error({"type": ["string", 1]})


def test_const_enum_and_finite_numbers():
    assert_valid(2, {"const": 2})
    assert_invalid(3, {"const": 2})
    assert_valid("b", {"enum": ["a", "b"]})
    assert_invalid("c", {"enum": ["a", "b"]})
    assert_invalid(math.nan, {"type": "number"})
    assert_invalid(math.inf, {"minimum": 0})
    assert_invalid(True, {"const": 1})
    assert_invalid(False, {"enum": [0]})
    assert_valid(1, {"const": 1.0})
    assert_valid({"value": [True, 1]}, {"const": {"value": [True, 1]}})
    assert_invalid({"value": [True]}, {"const": {"value": [1]}})
    assert_invalid([True], {"const": [1]})
    assert_invalid([1], {"const": [1, 1]})
    assert_invalid({"a": 1}, {"const": {"b": 1}})


def test_any_of_and_one_of_require_the_right_number_of_matches():
    any_of = {"anyOf": [{"type": "string"}, {"type": "null"}]}
    assert_valid(None, any_of)
    assert_invalid(1, any_of)
    one_of = {"oneOf": [{"type": "number"}, {"minimum": 0}]}
    assert_valid(-1, one_of)
    assert_invalid(1, one_of)
    assert_invalid(1, {"oneOf": [{"type": "string"}, {"type": "null"}]})


def test_conditional_then_else_and_absent_branches():
    schema = {
        "type": "object",
        "if": {"required": ["a"]},
        "then": {"required": ["b"]},
        "else": {"required": ["c"]},
    }
    assert_valid({"a": 1, "b": 2}, schema)
    assert_valid({"c": 3}, schema)
    assert_invalid({"a": 1}, schema)
    assert_invalid({}, schema)
    assert_valid({}, {"if": {"const": 1}})
    assert_valid(1, {"if": {"const": 1}, "then": True})


def test_object_required_additional_and_dependent_properties():
    schema = {
        "type": "object",
        "required": ["kind"],
        "properties": {"kind": {"type": "string"}, "count": {"type": "integer"}},
        "additionalProperties": {"type": "string"},
        "dependentRequired": {"count": ["unit"]},
    }
    assert_valid({"kind": "x", "count": 1, "unit": "items"}, schema)
    assert_invalid({}, schema, "$")
    assert_invalid({"kind": "x", "extra": 1}, schema, "$.extra")
    assert_invalid({"kind": "x", "count": 1}, schema, "$")
    closed: dict[str, Any] = deepcopy(schema)
    closed["additionalProperties"] = False
    assert_invalid({"kind": "x", "extra": "x"}, closed, "$.extra")
    opened: dict[str, Any] = deepcopy(schema)
    opened["additionalProperties"] = True
    assert_valid({"kind": "x", "extra": None}, opened)


def test_array_prefix_items_bounds_and_uniqueness():
    schema = {
        "type": "array",
        "prefixItems": [{"type": "string"}, {"type": "integer"}],
        "items": {"type": "boolean"},
        "minItems": 2,
        "maxItems": 4,
        "uniqueItems": True,
    }
    assert_valid(["x", 1, True, False], schema)
    assert_valid(["x", 1], schema)
    assert_valid(["x"], {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}]})
    assert_invalid(["x"], schema)
    assert_invalid(["x", 1, True, False, True], schema)
    assert_invalid([1, 1], schema, "$[0]")
    assert_invalid(["x", 1, "bad"], schema, "$[2]")
    assert_invalid(["x", 1, True, True], schema)
    assert_invalid([1, 1.0], {"uniqueItems": True})


def test_string_length_pattern_and_number_bounds():
    assert_valid("ab", {"minLength": 2, "maxLength": 2})
    assert_invalid("a", {"minLength": 2})
    assert_invalid("abc", {"maxLength": 2})
    assert_valid("abc-123", {"pattern": r"^[a-z]+-\d+$"})
    assert_invalid("123-abc", {"pattern": r"^[a-z]+-\d+$"})
    assert_valid(1, {"minimum": 1, "maximum": 1})
    assert_invalid(0, {"minimum": 1})
    assert_invalid(2, {"maximum": 1})


@pytest.mark.parametrize(
    "value",
    ["2026-11-21T01:02:03Z", "2026-11-21t01:02:03.123+08:00", "1990-12-31T23:59:60Z"],
)
def test_rfc3339_date_time_accepts_valid_values(value):
    assert_valid(value, {"format": "date-time"})


@pytest.mark.parametrize(
    "value",
    [
        "2026-11-21 01:02:03Z",
        "2026-02-30T01:02:03Z",
        "2026-11-21T24:00:00Z",
        "2026-11-21T01:02:03+24:00",
    ],
)
def test_rfc3339_date_time_rejects_invalid_values(value):
    assert_invalid(value, {"format": "date-time"})


def test_uri_formats_and_unknown_format_are_assertions():
    assert_valid("https://example.com/a?b=c", {"format": "uri"})
    assert_valid("urn:ars:example", {"format": "uri"})
    assert_valid("../relative", {"format": "uri-reference"})
    assert_valid("", {"format": "uri-reference"})
    assert_invalid("relative", {"format": "uri"})
    assert_invalid("https://example.com/a b", {"format": "uri"})
    assert_invalid("https://example.com/%zz", {"format": "uri"})
    assert_invalid("https://例.example", {"format": "uri"})
    assert_invalid("http://example.com:bad/", {"format": "uri"})
    assert_schema_error({"format": "email"})


def test_public_definition_api_and_error_types_are_distinct():
    schema = {"type": "object", "propertyNames": {"pattern": r"^com\.example\."}}
    assert validate_schema_definition(schema) is None
    with pytest.raises(ContractSchemaError):
        validate_schema_definition({"contains": {"type": "string"}})
    with pytest.raises(ContractValidationError):
        validate_contract({"bad": 1}, schema)
    assert not issubclass(ContractSchemaError, ContractValidationError)
    assert not issubclass(ContractValidationError, ContractSchemaError)


@pytest.mark.parametrize(
    "keyword", ["not", "contains", "maxProperties", "minProperties", "patternProperties"]
)
def test_unsupported_validation_keywords_fail_definition_validation(keyword):
    assert_schema_error({keyword: {"type": "string"}})


def test_bad_if_and_composition_schema_errors_are_never_instance_mismatches():
    bad_if = {"if": {"not": {"type": "string"}}, "then": True}
    bad_any = {"anyOf": [{"type": "string"}, {"contains": {"type": "string"}}]}
    bad_one = {"oneOf": [{"$ref": "#/$defs/missing"}, {"type": "string"}]}
    for schema in (bad_if, bad_any, bad_one):
        with pytest.raises(ContractSchemaError):
            validate_contract("x", schema)


def test_zero_progress_cycles_through_composition_are_rejected_statically():
    schema = {"allOf": [{"type": "object"}, {"anyOf": [{"type": "null"}, {"$ref": "#"}]}]}
    with pytest.raises(ContractSchemaError, match="without instance progress"):
        validate_schema_definition(schema)


def test_const_and_enum_instance_objects_are_not_traversed_as_schemas():
    instance = {"not": {"contains": "not a schema"}, "$ref": "external:value"}
    assert_valid(instance, {"const": instance})
    assert_valid(instance, {"enum": [instance]})
    assert_schema_error({"$ref": "#/const", "const": {"type": "string"}})


def test_invalid_pointer_escape_array_reference_and_boolean_root_reference():
    assert_schema_error({"$ref": "#/$defs/a~2b", "$defs": {"a~2b": {"type": "string"}}})
    assert_valid("x", {"allOf": [{"type": "string"}], "$ref": "#/allOf/0"})
    assert_schema_error({"$ref": "#/allOf/9", "allOf": [{"type": "string"}]})
    assert_schema_error({"$ref": "#/$defs/empty", "$defs": {"empty": {}}})
    assert_schema_error({"$ref": "#/$defs/anything", "$defs": {"anything": True}})


@pytest.mark.parametrize("index", ["00", "01", "-1", "+0", " 0", "0 ", "０", "٠"])
def test_array_reference_rejects_noncanonical_indices(index):
    schema = {"allOf": [{"type": "string"}, {"type": "string"}], "$ref": f"#/allOf/{index}"}
    with pytest.raises(ContractSchemaError, match="unresolvable"):
        validate_schema_definition(schema)
    with pytest.raises(ContractSchemaError, match="unresolvable"):
        validate_contract("x", schema)


def test_array_reference_accepts_zero_and_object_double_zero_key():
    array_schema = {"allOf": [{"type": "string"}, {"type": "string"}], "$ref": "#/allOf/0"}
    assert validate_schema_definition(array_schema) is None
    assert validate_contract("x", array_schema) is None

    object_schema = {"$defs": {"00": {"const": "object-key"}}, "$ref": "#/$defs/00"}
    assert validate_schema_definition(object_schema) is None
    assert validate_contract("object-key", object_schema) is None


def test_property_names_and_non_string_object_keys():
    schema = {"type": "object", "propertyNames": {"pattern": r"^com\.example\."}}
    assert_valid({"com.example.safe": {"free": "value"}}, schema)
    assert_invalid({"stack": "denied"}, schema, "$.stack")
    assert_invalid({1: "denied"}, schema, "$")
    assert_invalid({"anything": 1}, {"type": "object", "propertyNames": False}, "$.anything")
    assert_valid({}, {"type": "object", "propertyNames": False})


def test_pattern_keeps_search_semantics_and_strict_dollar_end():
    assert_valid("abcd", {"pattern": "bc"})
    assert_valid("a$b", {"pattern": r"\$"})
    assert_valid("abc$", {"pattern": r"abc\$"})
    assert_valid("a$b", {"pattern": "[$]"})
    assert_valid("$", {"pattern": "[$]$"})
    assert_valid("]", {"pattern": "[]]$"})
    assert_valid("$", {"pattern": "[^x]$"})
    assert_invalid("$\n", {"pattern": "[$]$"})
    assert_invalid("abc\n", {"pattern": "^abc$"})


@pytest.mark.parametrize("pattern", ["[", "\\"])
def test_invalid_patterns_are_schema_errors(pattern):
    assert_schema_error({"pattern": pattern})
    assert_schema_error({"pattern": 3})


def test_deep_instance_evaluation_is_bounded_after_recursive_schema_is_accepted():
    schema = {
        "$defs": {
            "node": {
                "type": "object",
                "properties": {"next": {"anyOf": [{"type": "null"}, {"$ref": "#/$defs/node"}]}},
            }
        },
        "$ref": "#/$defs/node",
    }
    value = None
    for _ in range(70):
        value = {"next": value}
    assert_invalid(value, schema)


def test_shared_subschema_objects_and_boolean_references_are_valid():
    shared = {"type": "string"}
    assert_valid("x", {"allOf": [shared, shared]})
    assert_valid("x", {"$ref": "#/$defs/yes", "$defs": {"yes": True}, "type": "string"})


def test_python_container_cycle_is_not_accepted_as_json_schema():
    schema = {"type": "object", "properties": {}}
    schema["properties"]["self"] = schema
    assert_schema_error(schema)


@pytest.mark.parametrize(
    "schema",
    [
        {"allOf": {}},
        {"allOf": []},
        {"prefixItems": {}},
        {"properties": []},
        {"$defs": [], "type": "object"},
        {"properties": {1: {"type": "string"}}},
    ],
)
def test_malformed_schema_containers_are_rejected(schema):
    assert_schema_error(schema)


@pytest.mark.parametrize(
    "schema",
    [
        {"type": ["string", "string"]},
        {"minLength": -1},
        {"maxItems": True},
        {"minimum": math.nan},
        {"maximum": math.inf},
        {"minimum": "0"},
        {"minimum": True},
        {"uniqueItems": "true"},
        {"enum": []},
        {"enum": {}},
        {"required": "name"},
        {"required": ["name", 1]},
        {"required": ["name", "name"]},
        {"dependentRequired": []},
        {"dependentRequired": {1: ["name"]}},
    ],
)
def test_malformed_keyword_values_are_schema_errors(schema):
    assert_schema_error(schema)


def test_reference_must_identify_a_schema_not_an_annotation_or_bad_array_member():
    assert_schema_error({"$ref": "#/title", "title": "not a schema"})
    assert_schema_error({"$ref": "#/allOf/nope", "allOf": [{"type": "string"}]})
