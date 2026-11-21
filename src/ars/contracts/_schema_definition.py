"""Schema-definition validation and strict JSON Schema pattern handling."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

_MAX_SCHEMA_DEPTH = 64
_ANNOTATIONS = {
    "$schema",
    "$id",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
}
_ASSERTIONS = {
    "$ref",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "dependentRequired",
    "enum",
    "format",
    "if",
    "items",
    "maxItems",
    "maxLength",
    "maximum",
    "minItems",
    "minLength",
    "minimum",
    "oneOf",
    "pattern",
    "prefixItems",
    "properties",
    "propertyNames",
    "required",
    "type",
    "uniqueItems",
}
_SUPPORTED = _ASSERTIONS | _ANNOTATIONS | {"$defs", "then", "else"}
_SINGLE_SCHEMA = {"additionalProperties", "items", "propertyNames", "if", "then", "else"}
_LIST_SCHEMA = {"allOf", "anyOf", "oneOf", "prefixItems"}
_MAP_SCHEMA = {"$defs", "properties"}
_INTEGER_KEYWORDS = {"minItems", "maxItems", "minLength", "maxLength"}
_TYPES = {"null", "boolean", "object", "array", "number", "string", "integer"}
_FORMATS = {"date-time", "uri", "uri-reference"}
_POINTER_PART = re.compile(r"^(?:[^~]|~[01])*$")
_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]*")


class ContractSchemaError(ValueError):
    """The contract schema itself is malformed or uses unsupported semantics."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}")


@dataclass(slots=True)
class _DefinitionWalk:
    active: set[int] = field(default_factory=set)
    nodes: dict[int, tuple[dict[str, Any], str]] = field(default_factory=dict)
    references: list[tuple[dict[str, Any], str]] = field(default_factory=list)


def validate_schema_definition(schema: dict[str, Any]) -> None:
    """Fail closed on malformed schemas and every unsupported validation keyword."""
    if not isinstance(schema, dict) or not schema:
        raise ContractSchemaError("$", "contract schema must be a non-empty object")
    if not _ASSERTIONS.intersection(schema):
        raise ContractSchemaError("$", "contract schema has no validation keywords")
    walk = _DefinitionWalk()
    _walk_schema(schema, "$", 0, walk)
    resolved = _resolve_references(schema, walk.references, walk.nodes)
    _assert_effective_contract(schema, resolved, walk.nodes)
    finished: set[int] = set()
    for node, path in walk.nodes.values():
        _check_zero_progress(node, path, resolved, set(), finished)


def _walk_schema(
    schema: Any,
    path: str,
    depth: int,
    walk: _DefinitionWalk,
) -> None:
    if isinstance(schema, bool):
        return
    if depth > _MAX_SCHEMA_DEPTH:
        raise ContractSchemaError(path, "schema definition depth exceeded")
    if not isinstance(schema, dict):
        raise ContractSchemaError(path, "subschema must be an object or boolean")
    marker = id(schema)
    if marker in walk.active:
        raise ContractSchemaError(path, "Python schema object contains a container cycle")
    if marker in walk.nodes:
        return
    _validate_keywords(schema, path)
    walk.nodes[marker] = (schema, path)
    if "$ref" in schema:
        walk.references.append((schema, path))
    walk.active.add(marker)
    try:
        _walk_children(schema, path, depth, walk)
    finally:
        walk.active.remove(marker)


def _walk_children(
    schema: dict[str, Any],
    path: str,
    depth: int,
    walk: _DefinitionWalk,
) -> None:
    for keyword in _SINGLE_SCHEMA.intersection(schema):
        _walk_schema(schema[keyword], f"{path}/{keyword}", depth + 1, walk)
    for keyword in _LIST_SCHEMA.intersection(schema):
        children = schema[keyword]
        if not isinstance(children, list) or (keyword != "prefixItems" and not children):
            raise ContractSchemaError(f"{path}/{keyword}", "expected a non-empty schema array")
        for index, child in enumerate(children):
            _walk_schema(child, f"{path}/{keyword}/{index}", depth + 1, walk)
    for keyword in _MAP_SCHEMA.intersection(schema):
        children = schema[keyword]
        if not isinstance(children, dict):
            raise ContractSchemaError(f"{path}/{keyword}", "expected an object of schemas")
        for name, child in children.items():
            if not isinstance(name, str):
                raise ContractSchemaError(
                    f"{path}/{keyword}", "schema member names must be strings"
                )
            _walk_schema(child, f"{path}/{keyword}/{name}", depth + 1, walk)


def _validate_keywords(schema: dict[str, Any], path: str) -> None:
    unsupported = schema.keys() - _SUPPORTED
    if unsupported:
        names = sorted(map(str, unsupported))
        raise ContractSchemaError(path, f"unsupported schema keywords: {names!r}")
    if "type" in schema:
        _validate_type_declaration(schema["type"], path)
    if "pattern" in schema:
        if not isinstance(schema["pattern"], str):
            raise ContractSchemaError(f"{path}/pattern", "pattern must be a string")
        compile_contract_pattern(schema["pattern"], f"{path}/pattern")
    if "format" in schema and schema["format"] not in _FORMATS:
        raise ContractSchemaError(f"{path}/format", "unsupported format assertion")
    _validate_value_keywords(schema, path)


def _validate_type_declaration(value: Any, path: str) -> None:
    choices = value if isinstance(value, list) else [value]
    if not choices or any(
        not isinstance(choice, str) or choice not in _TYPES for choice in choices
    ):
        raise ContractSchemaError(f"{path}/type", "invalid type declaration")
    if isinstance(value, list) and len(choices) != len(set(choices)):
        raise ContractSchemaError(f"{path}/type", "type alternatives must be unique")


def _validate_value_keywords(schema: dict[str, Any], path: str) -> None:
    for keyword in _INTEGER_KEYWORDS.intersection(schema):
        value = schema[keyword]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ContractSchemaError(f"{path}/{keyword}", "expected a non-negative integer")
    for keyword in ("minimum", "maximum"):
        if keyword in schema and not _is_finite_number(schema[keyword]):
            raise ContractSchemaError(f"{path}/{keyword}", "expected a finite JSON number")
    if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
        raise ContractSchemaError(f"{path}/uniqueItems", "expected a boolean")
    if "enum" in schema and (not isinstance(schema["enum"], list) or not schema["enum"]):
        raise ContractSchemaError(f"{path}/enum", "expected a non-empty array")
    if "required" in schema:
        _validate_string_array(schema["required"], f"{path}/required")
    if "dependentRequired" in schema:
        _validate_dependencies(schema["dependentRequired"], path)


def _validate_string_array(value: Any, path: str) -> None:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ContractSchemaError(path, "expected an array of strings")
    if len(value) != len(set(value)):
        raise ContractSchemaError(path, "entries must be unique")


def _validate_dependencies(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractSchemaError(f"{path}/dependentRequired", "expected an object")
    for name, dependencies in value.items():
        if not isinstance(name, str):
            raise ContractSchemaError(f"{path}/dependentRequired", "property names must be strings")
        _validate_string_array(dependencies, f"{path}/dependentRequired/{name}")


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and (not isinstance(value, float) or math.isfinite(value))
    )


def _resolve_references(
    root: dict[str, Any],
    references: list[tuple[dict[str, Any], str]],
    nodes: dict[int, tuple[dict[str, Any], str]],
) -> dict[int, Any]:
    resolved: dict[int, Any] = {}
    for source, path in references:
        ref = source["$ref"]
        target = resolve_schema_reference(root, ref, path)
        if not isinstance(target, (dict, bool)) or (
            isinstance(target, dict) and id(target) not in nodes
        ):
            raise ContractSchemaError(path, "$ref target is not a schema location")
        resolved[id(source)] = target
    return resolved


def resolve_schema_reference(root: dict[str, Any], ref: Any, path: str) -> Any:
    """Resolve a validated local JSON Pointer without accepting external references."""
    if not isinstance(ref, str) or (ref != "#" and not ref.startswith("#/")):
        raise ContractSchemaError(path, "only local JSON Pointer $ref values are supported")
    target: Any = root
    for raw_part in ref[1:].split("/")[1:]:
        if _POINTER_PART.fullmatch(raw_part) is None:
            raise ContractSchemaError(path, f"invalid JSON Pointer $ref: {ref}")
        part = raw_part.replace("~1", "/").replace("~0", "~")
        target = _pointer_child(target, part, ref, path)
    return target


def _pointer_child(target: Any, part: str, ref: str, path: str) -> Any:
    if isinstance(target, dict) and part in target:
        return target[part]
    if (
        isinstance(target, list)
        and _ARRAY_INDEX.fullmatch(part) is not None
        and int(part) < len(target)
    ):
        return target[int(part)]
    raise ContractSchemaError(path, f"unresolvable $ref: {ref}")


def _assert_effective_contract(
    schema: dict[str, Any], resolved: dict[int, Any], nodes: dict[int, tuple[dict[str, Any], str]]
) -> None:
    current = schema
    seen: set[int] = set()
    while not (_ASSERTIONS - {"$ref"}).intersection(current):
        if id(current) in seen:
            raise ContractSchemaError(
                nodes[id(current)][1], "cyclic $ref without instance progress"
            )
        if "$ref" not in current:
            raise ContractSchemaError(nodes[id(current)][1], "contract has no effective assertion")
        seen.add(id(current))
        target = resolved[id(current)]
        if not isinstance(target, dict):
            raise ContractSchemaError(
                nodes[id(current)][1], "contract cannot reference a boolean schema"
            )
        current = target


def _check_zero_progress(
    schema: Any,
    path: str,
    resolved: dict[int, Any],
    visiting: set[int],
    finished: set[int],
) -> None:
    if not isinstance(schema, dict) or id(schema) in finished:
        return
    marker = id(schema)
    if marker in visiting:
        raise ContractSchemaError(path, "cyclic $ref without instance progress")
    visiting.add(marker)
    if "$ref" in schema:
        target = resolved[marker]
        _check_zero_progress(target, path, resolved, visiting, finished)
    for keyword in ("allOf", "anyOf", "oneOf", "if", "then", "else"):
        children = schema.get(keyword, [])
        if isinstance(children, list):
            for child in children:
                _check_zero_progress(child, path, resolved, visiting, finished)
        else:
            _check_zero_progress(children, path, resolved, visiting, finished)
    visiting.remove(marker)
    finished.add(marker)


@lru_cache(maxsize=128)
def _compile_cached(pattern: str) -> re.Pattern[str]:
    return re.compile(_strict_dollar(pattern))


def compile_contract_pattern(pattern: str, path: str = "$/pattern") -> re.Pattern[str]:
    """Compile a search-pattern where unescaped, non-class '$' means absolute end."""
    try:
        return _compile_cached(pattern)
    except (re.error, ValueError) as error:
        raise ContractSchemaError(path, f"invalid pattern: {error}") from error


def _strict_dollar(pattern: str) -> str:
    output: list[str] = []
    in_class = False
    class_first = False
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\" and index + 1 < len(pattern):
            output.append(pattern[index : index + 2])
            index += 2
            class_first = False
            continue
        if not in_class:
            if char == "[":
                in_class, class_first = True, True
            elif char == "$":
                output.append(r"\Z")
                index += 1
                continue
            output.append(char)
            index += 1
            continue
        if class_first and char == "^":
            output.append(char)
            index += 1
            continue
        if char == "]" and not class_first:
            in_class = False
        class_first = False
        output.append(char)
        index += 1
    return "".join(output)
