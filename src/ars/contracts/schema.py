"""Strict JSON Schema 2020-12 subset used by the frozen ARS contracts."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from ars.contracts._schema_definition import (
    ContractSchemaError,
    compile_contract_pattern,
    resolve_schema_reference,
    validate_schema_definition,
)

__all__ = [
    "ContractSchemaError",
    "ContractValidationError",
    "validate_contract",
    "validate_schema_definition",
]

_MAX_EVALUATION_DEPTH = 64
_DATE_TIME = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[Tt](\d{2}):(\d{2}):(\d{2})"
    r"(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)
_LEAP_SECOND = re.compile(r":60(?=(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$)")
_URI_FORBIDDEN = re.compile(r'[\x00-\x20<>"\\^`{|}]')
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_URI_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


class ContractValidationError(ValueError):
    """An instance-validation error with a stable JSON-like instance path."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}")


@dataclass(frozen=True, slots=True)
class _Evaluation:
    root: dict[str, Any]
    path: str
    depth: int

    def child(self, path: str | None = None) -> _Evaluation:
        return _Evaluation(self.root, path or self.path, self.depth + 1)


def validate_contract(instance: Any, schema: dict[str, Any]) -> None:
    """Validate a schema definition first, then validate the supplied instance."""
    validate_schema_definition(schema)
    _validate(instance, schema, _Evaluation(schema, "$", 0))


def _validate(instance: Any, schema: Any, context: _Evaluation) -> None:
    if context.depth > _MAX_EVALUATION_DEPTH:
        raise ContractValidationError(context.path, "instance evaluation depth exceeded")
    if schema is True:
        return
    if schema is False:
        raise ContractValidationError(context.path, "value is forbidden")
    _validate_json_number(instance, context.path)
    if "$ref" in schema:
        target = resolve_schema_reference(context.root, schema["$ref"], context.path)
        _validate(instance, target, context.child())
    _validate_type(instance, schema.get("type"), context.path)
    _validate_values(instance, schema, context.path)
    _validate_composition(instance, schema, context)
    _validate_conditional(instance, schema, context)
    if isinstance(instance, dict):
        _validate_object(instance, schema, context)
    if isinstance(instance, list):
        _validate_array(instance, schema, context)
    if isinstance(instance, str):
        _validate_string(instance, schema, context.path)
    if _is_number(instance):
        _validate_number(instance, schema, context.path)


def _validate_type(instance: Any, expected: Any, path: str) -> None:
    if expected is None:
        return
    choices = expected if isinstance(expected, list) else [expected]
    if not any(_matches_type(instance, choice) for choice in choices):
        raise ContractValidationError(path, f"expected type {expected!r}")


def _matches_type(instance: Any, expected: str) -> bool:
    if expected == "object":
        matches = isinstance(instance, dict)
    elif expected == "array":
        matches = isinstance(instance, list)
    elif expected == "string":
        matches = isinstance(instance, str)
    elif expected == "boolean":
        matches = isinstance(instance, bool)
    elif expected == "null":
        matches = instance is None
    elif expected == "integer":
        matches = _is_integer(instance)
    else:
        matches = _is_number(instance)
    return matches


def _is_integer(instance: Any) -> bool:
    if isinstance(instance, int):
        return not isinstance(instance, bool)
    return isinstance(instance, float) and math.isfinite(instance) and instance.is_integer()


def _is_number(instance: Any) -> bool:
    return (
        isinstance(instance, (int, float))
        and not isinstance(instance, bool)
        and (not isinstance(instance, float) or math.isfinite(instance))
    )


def _validate_json_number(instance: Any, path: str) -> None:
    if isinstance(instance, float) and not math.isfinite(instance):
        raise ContractValidationError(path, "JSON numbers must be finite")


def _validate_values(instance: Any, schema: dict[str, Any], path: str) -> None:
    if "const" in schema and not _json_equal(instance, schema["const"]):
        raise ContractValidationError(path, "value does not match const")
    if "enum" in schema and not any(_json_equal(instance, value) for value in schema["enum"]):
        raise ContractValidationError(path, "value is not in enum")


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if _is_number(left) and _is_number(right):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            _json_equal(left[key], right[key]) for key in left
        )
    return type(left) is type(right) and left == right


def _validate_composition(instance: Any, schema: dict[str, Any], context: _Evaluation) -> None:
    for child in schema.get("allOf", []):
        _validate(instance, child, context.child())
    if "anyOf" in schema and not any(
        _matches(instance, child, context) for child in schema["anyOf"]
    ):
        raise ContractValidationError(context.path, "no anyOf branch matched")
    if "oneOf" in schema:
        matches = sum(_matches(instance, child, context) for child in schema["oneOf"])
        if matches != 1:
            raise ContractValidationError(context.path, f"oneOf matched {matches} branches")


def _matches(instance: Any, schema: Any, context: _Evaluation) -> bool:
    try:
        _validate(instance, schema, context.child())
    except ContractValidationError:
        return False
    return True


def _validate_conditional(instance: Any, schema: dict[str, Any], context: _Evaluation) -> None:
    if "if" not in schema:
        return
    condition = _matches(instance, schema["if"], context)
    keyword = "then" if condition else "else"
    if keyword in schema:
        _validate(instance, schema[keyword], context.child())


def _validate_object(
    instance: dict[str, Any], schema: dict[str, Any], context: _Evaluation
) -> None:
    for name in instance:
        if not isinstance(name, str):
            raise ContractValidationError(context.path, "JSON object keys must be strings")
    for name in schema.get("required", []):
        if name not in instance:
            raise ContractValidationError(context.path, f"missing required property {name!r}")
    if "propertyNames" in schema:
        for name in instance:
            child = context.child(f"{context.path}.{name}")
            _validate(name, schema["propertyNames"], child)
    _validate_properties(instance, schema, context)
    for name, dependencies in schema.get("dependentRequired", {}).items():
        if name in instance:
            _validate_dependencies(instance, name, dependencies, context.path)


def _validate_properties(
    instance: dict[str, Any], schema: dict[str, Any], context: _Evaluation
) -> None:
    properties = schema.get("properties", {})
    additional = schema.get("additionalProperties", True)
    for name, value in instance.items():
        child = context.child(f"{context.path}.{name}")
        if name in properties:
            _validate(value, properties[name], child)
        elif additional is False:
            raise ContractValidationError(child.path, "additional property is forbidden")
        elif additional is not True:
            _validate(value, additional, child)


def _validate_dependencies(
    instance: dict[str, Any], name: str, dependencies: list[str], path: str
) -> None:
    for dependency in dependencies:
        if dependency not in instance:
            raise ContractValidationError(path, f"property {name!r} requires {dependency!r}")


def _validate_array(instance: list[Any], schema: dict[str, Any], context: _Evaluation) -> None:
    _check_bounds(len(instance), schema, context.path, "Items")
    prefix = schema.get("prefixItems", [])
    for index, child_schema in enumerate(prefix):
        if index < len(instance):
            child = context.child(f"{context.path}[{index}]")
            _validate(instance[index], child_schema, child)
    if "items" in schema:
        for index in range(len(prefix), len(instance)):
            child = context.child(f"{context.path}[{index}]")
            _validate(instance[index], schema["items"], child)
    if schema.get("uniqueItems"):
        duplicates = any(
            _json_equal(item, previous)
            for index, item in enumerate(instance)
            for previous in instance[:index]
        )
        if duplicates:
            raise ContractValidationError(context.path, "array items are not unique")


def _validate_string(instance: str, schema: dict[str, Any], path: str) -> None:
    _check_bounds(len(instance), schema, path, "Length")
    if "pattern" in schema:
        pattern = compile_contract_pattern(schema["pattern"])
        if pattern.search(instance) is None:
            raise ContractValidationError(path, "string does not match pattern")
    if "format" in schema and not _valid_format(instance, schema["format"]):
        raise ContractValidationError(path, f"invalid {schema['format']} value")


def _check_bounds(value: int, schema: dict[str, Any], path: str, suffix: str) -> None:
    minimum = schema.get(f"min{suffix}")
    maximum = schema.get(f"max{suffix}")
    if minimum is not None and value < minimum:
        raise ContractValidationError(path, f"length is below min{suffix}")
    if maximum is not None and value > maximum:
        raise ContractValidationError(path, f"length exceeds max{suffix}")


def _validate_number(instance: int | float, schema: dict[str, Any], path: str) -> None:
    if "minimum" in schema and instance < schema["minimum"]:
        raise ContractValidationError(path, "number is below minimum")
    if "maximum" in schema and instance > schema["maximum"]:
        raise ContractValidationError(path, "number exceeds maximum")


def _valid_format(value: str, format_name: str) -> bool:
    if format_name == "date-time":
        return _valid_date_time(value)
    return _valid_uri(value, absolute=format_name == "uri")


def _valid_date_time(value: str) -> bool:
    if _DATE_TIME.fullmatch(value) is None:
        return False
    normalized = _LEAP_SECOND.sub(":59", value).replace("t", "T").replace("z", "Z")
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def _valid_uri(value: str, *, absolute: bool) -> bool:
    if not value.isascii() or _URI_FORBIDDEN.search(value) or _BAD_PERCENT.search(value):
        return False
    if absolute and _URI_SCHEME.match(value) is None:
        return False
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return False
    return not absolute or bool(parsed.scheme)
