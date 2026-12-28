"""Validate frozen contract semantics without modifying contract artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.schema import ContractSchemaError, validate_schema_definition

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = Path("common/compatibility-v1.json")
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
MAX_DISPLAY_LENGTH = 100
OPENAPI_PATH = "openapi/skill.yaml"
SPI_README_PATH = "plugin-spi/skill/README.md"
POLICIES = frozenset({"frozen-v1", "additive-v1"})
HTTP_OPERATIONS = frozenset({"get", "put", "post", "delete", "options", "head", "patch", "trace"})
# fmt: off
OPENAPI_FIELDS = {
    "": {"paths": "%p", "webhooks": ">p", "components": "c"},
    "c": {"schemas": ">s", "responses": ">r", "parameters": ">a", "requestBodies": ">q",
           "headers": ">h", "callbacks": ">%p", "pathItems": ">p",
           "examples": "x", "securitySchemes": "x", "links": "x"},
    "p": {**dict.fromkeys(HTTP_OPERATIONS, "o"), "parameters": "*a"},
    "o": {"parameters": "*a", "requestBody": "q", "responses": "%r", "callbacks": ">%p"},
    "a": {"schema": "s", "content": ">m"}, "h": {"schema": "s", "content": ">m"},
    "q": {"content": ">m"}, "r": {"headers": ">h", "content": ">m"},
    "m": {"schema": "s", "encoding": ">e"}, "e": {"headers": ">h"},
}
_COMPOSITIONS = frozenset(("$ref", "allOf", "anyOf", "oneOf", "if", "then", "else",
                           "dependentRequired", "dependentSchemas"))
# fmt: on
SCHEMA_MARKER = "$ars-compatibility-schema"
type DiffResult = tuple[list[str], list[str]]
type SchemaMap = dict[str, dict[str, object]]
ANNOTATIONS = frozenset({"title", "description", "$comment", "examples"})
SCHEMA_VALUE_KEYWORDS = frozenset(
    {
        "additionalProperties",
        "contains",
        "contentSchema",
        "else",
        "if",
        "items",
        "not",
        "propertyNames",
        "then",
        "unevaluatedItems",
        "unevaluatedProperties",
    }
)
SCHEMA_ARRAY_KEYWORDS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
SCHEMA_MAP_KEYWORDS = frozenset(
    {"$defs", "definitions", "dependentSchemas", "patternProperties", "properties"}
)
ROOT_VALIDATION_KEYWORDS = frozenset(
    {
        "$dynamicRef",
        "$ref",
        "additionalProperties",
        "allOf",
        "anyOf",
        "const",
        "contains",
        "dependentRequired",
        "dependentSchemas",
        "enum",
        "exclusiveMaximum",
        "exclusiveMinimum",
        "format",
        "if",
        "items",
        "maxContains",
        "maxItems",
        "maxLength",
        "maxProperties",
        "maximum",
        "minContains",
        "minItems",
        "minLength",
        "minProperties",
        "minimum",
        "multipleOf",
        "not",
        "oneOf",
        "pattern",
        "patternProperties",
        "prefixItems",
        "properties",
        "propertyNames",
        "required",
        "type",
        "unevaluatedItems",
        "unevaluatedProperties",
        "uniqueItems",
    }
)


class CompatibilityError(ValueError):
    """A contract or compatibility input is invalid."""


@dataclass(frozen=True)
class Artifact:
    semantic: object
    digest: str


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key {key!r}")
        result[key] = value
    return result


def _load_json(path: Path, display_path: str) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, ValueError) as error:
        raise CompatibilityError(f"{display_path}: {error}") from error


def _inspect_yaml(node: yaml.Node, active: set[int]) -> None:
    identity = id(node)
    if identity in active:
        raise ValueError("recursive YAML aliases are not JSON-compatible")
    active.add(identity)
    try:
        if isinstance(node, yaml.MappingNode):
            keys: set[str] = set()
            for key_node, value_node in node.value:
                if (
                    not isinstance(key_node, yaml.ScalarNode)
                    or key_node.tag != "tag:yaml.org,2002:str"
                ):
                    raise ValueError("mapping keys must be strings")
                if key_node.value in keys:
                    raise ValueError(f"duplicate YAML mapping key {key_node.value!r}")
                keys.add(key_node.value)
                _inspect_yaml(value_node, active)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                _inspect_yaml(child, active)
    finally:
        active.remove(identity)


def _json_value(value: object, active: set[int]) -> object:
    if value is None or type(value) in {str, bool, int}:
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite YAML number is not JSON-compatible")
        return value
    if isinstance(value, (list, dict)):
        identity = id(value)
        if identity in active:
            raise ValueError("recursive YAML aliases are not JSON-compatible")
        active.add(identity)
        try:
            if isinstance(value, list):
                return [_json_value(item, active) for item in value]
            result: dict[str, object] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("mapping keys must be strings")
                result[key] = _json_value(item, active)
            return result
        finally:
            active.remove(identity)
    raise ValueError(f"unsupported YAML value type {type(value).__name__}")


def _load_yaml(path: Path, display_path: str) -> object:
    try:
        text = path.read_text(encoding="utf-8")
        events = yaml.parse(text, Loader=yaml.SafeLoader)
        if any(isinstance(event, yaml.AliasEvent) for event in events):
            raise CompatibilityError(f"{display_path}: YAML aliases are not supported")
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except (OSError, UnicodeDecodeError) as error:
        raise CompatibilityError(f"{display_path}: {error}") from error
    except (yaml.YAMLError, RecursionError) as error:
        raise CompatibilityError(f"{display_path}: invalid YAML: {error}") from error
    if node is None:
        raise CompatibilityError(f"{display_path}: empty YAML document")
    try:
        _inspect_yaml(node, set())
        return _json_value(yaml.safe_load(text), set())
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise CompatibilityError(f"{display_path}: {error}") from error


def _artifact_kind(relative_path: Path) -> str | None:
    display_path = relative_path.as_posix()
    if display_path == OPENAPI_PATH:
        return "openapi"
    if display_path == SPI_README_PATH:
        return "spi"
    if relative_path.name.endswith(".schema.json"):
        return "schema"
    if relative_path.name.endswith(".golden.json"):
        return "golden"
    if relative_path.name.endswith(".json") and "golden" in relative_path.parts[:-1]:
        return "golden"
    return None


def _collect_paths(root: Path) -> dict[str, Path]:
    if not root.is_dir():
        raise CompatibilityError(f"{root}: contracts directory does not exist")
    artifacts: dict[str, Path] = {}
    for path in root.rglob("*.json"):
        relative_path = path.relative_to(root)
        if _artifact_kind(relative_path) is not None:
            artifacts[relative_path.as_posix()] = path
    for display_path in (OPENAPI_PATH, SPI_README_PATH):
        path = root / display_path
        if path.is_file():
            artifacts[display_path] = path
    if not artifacts:
        raise CompatibilityError(f"{root}: no contract artifacts found")
    return artifacts


def _pointer_token(value: object) -> str:
    return str(value).replace("~", "~0").replace("/", "~1")


def _child_pointer(pointer: str, token: object) -> str:
    return f"{pointer}/{_pointer_token(token)}"


def _validate_schema(value: object, relative: str) -> None:
    if not isinstance(value, dict):
        raise CompatibilityError(f"{relative}: schema root must be an object")
    if value.get("$schema") != SCHEMA_DIALECT:
        raise CompatibilityError(f"{relative}: /$schema must declare JSON Schema 2020-12")
    if not ROOT_VALIDATION_KEYWORDS.intersection(value):
        raise CompatibilityError(f"{relative}: /: no root validation keyword")
    try:
        validate_schema_definition(value)
    except ContractSchemaError as error:
        raise CompatibilityError(f"{relative}: {error}") from error


def _project_schema(value: object) -> object:
    if not isinstance(value, dict):
        return value
    projected: dict[str, object] = {}
    for keyword, child in value.items():
        if keyword in ANNOTATIONS:
            continue
        if keyword in SCHEMA_VALUE_KEYWORDS:
            projected[keyword] = _project_schema(child)
        elif keyword in SCHEMA_ARRAY_KEYWORDS and isinstance(child, list):
            projected[keyword] = [_project_schema(item) for item in child]
        elif keyword in SCHEMA_MAP_KEYWORDS and isinstance(child, dict):
            projected[keyword] = {name: _project_schema(item) for name, item in child.items()}
        else:
            projected[keyword] = child
    return projected


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def _read_artifacts(root: Path) -> tuple[dict[str, Artifact], list[str]]:
    artifacts: dict[str, Artifact] = {}
    errors: list[str] = []
    for relative, path in sorted(_collect_paths(root).items()):
        kind = _artifact_kind(Path(relative))
        try:
            if kind == "openapi":
                value = _load_yaml(path, relative)
                if not isinstance(value, dict):
                    raise CompatibilityError(f"{relative}: OpenAPI document root must be an object")
            elif kind == "spi":
                text = path.read_text(encoding="utf-8")
                value = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"
            else:
                value = _load_json(path, relative)
            if kind == "schema":
                _validate_schema(value, relative)
                value = _project_schema(value)
            artifacts[relative] = Artifact(value, _digest(value))
        except CompatibilityError as error:
            errors.append(str(error))
        except (OSError, TypeError, ValueError) as error:
            errors.append(f"{relative}: {error}")
    return artifacts, errors


def _load_manifest(root: Path) -> tuple[str, dict[str, str]]:
    display_path = MANIFEST_PATH.as_posix()
    manifest = _load_json(root / MANIFEST_PATH, display_path)
    if not isinstance(manifest, dict):
        raise CompatibilityError(f"{display_path}: manifest root must be an object")
    version = manifest.get("format_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != 1:
        raise CompatibilityError(f"{display_path}: /format_version must be 1")
    policy = manifest.get("compatibility_policy", "frozen-v1")
    if not isinstance(policy, str) or policy not in POLICIES:
        raise CompatibilityError(
            f"{display_path}: /compatibility_policy has unsupported value {policy!r}; "
            "expected frozen-v1 or additive-v1"
        )
    entries = manifest.get("artifacts")
    if not isinstance(entries, dict):
        raise CompatibilityError(f"{display_path}: /artifacts must be an object")
    frozen: dict[str, str] = {}
    for relative, digest in entries.items():
        if not isinstance(relative, str) or not isinstance(digest, str):
            raise CompatibilityError(f"{display_path}: artifact paths and digests must be strings")
        if not DIGEST_PATTERN.fullmatch(digest):
            raise CompatibilityError(f"{display_path}: invalid digest for {relative}")
        frozen[relative] = digest
    return policy, frozen


def _compare_manifest(artifacts: dict[str, Artifact], frozen: dict[str, str]) -> list[str]:
    errors: list[str] = []
    for relative in sorted(artifacts.keys() | frozen.keys()):
        if relative not in artifacts:
            errors.append(f"{relative}: frozen artifact is missing")
        elif relative not in frozen:
            errors.append(f"{relative}: artifact is not frozen in compatibility-v1.json")
        elif artifacts[relative].digest != frozen[relative]:
            errors.append(f"{relative}: semantic digest differs from frozen manifest")
    return errors


def _display(value: object) -> str:
    encoded = canonical_bytes(value).decode("utf-8")
    return encoded if len(encoded) <= MAX_DISPLAY_LENGTH else encoded[:97] + "..."


def _diff_dict(old: dict[str, object], new: dict[str, object], pointer: str) -> list[str]:
    differences: list[str] = []
    for key in sorted(old.keys() | new.keys()):
        child_pointer = _child_pointer(pointer, key)
        if key not in new:
            differences.append(f"{child_pointer}: removed {_display(old[key])}")
        elif key not in old:
            differences.append(f"{child_pointer}: added {_display(new[key])}")
        else:
            differences.extend(_diff_values(old[key], new[key], child_pointer))
    return differences


def _diff_list(old: list[object], new: list[object], pointer: str) -> list[str]:
    differences: list[str] = []
    for index in range(max(len(old), len(new))):
        child_pointer = _child_pointer(pointer, index)
        if index >= len(new):
            differences.append(f"{child_pointer}: removed {_display(old[index])}")
        elif index >= len(old):
            differences.append(f"{child_pointer}: added {_display(new[index])}")
        else:
            differences.extend(_diff_values(old[index], new[index], child_pointer))
    return differences


def _diff_values(old: object, new: object, pointer: str = "") -> list[str]:
    if canonical_bytes(old) == canonical_bytes(new):
        return []
    location = pointer or "/"
    if isinstance(old, dict) and isinstance(new, dict):
        return _diff_dict(old, new, pointer)
    if isinstance(old, list) and isinstance(new, list):
        return _diff_list(old, new, pointer)
    if type(old) is not type(new):
        return [f"{location}: JSON type changed from {type(old).__name__} to {type(new).__name__}"]
    return [f"{location}: value changed from {_display(old)} to {_display(new)}"]


def _compare_baseline(baseline: dict[str, Artifact], candidate: dict[str, Artifact]) -> list[str]:
    errors: list[str] = []
    for relative in sorted(baseline.keys() | candidate.keys()):
        if relative not in candidate:
            errors.append(f"{relative}: baseline artifact deleted")
        elif relative not in baseline:
            errors.append(f"{relative}: candidate artifact added")
        else:
            differences = _diff_values(baseline[relative].semantic, candidate[relative].semantic)
            errors.extend(f"{relative}: {difference}" for difference in differences)
    return errors


def _map_diff(old: object, new: object, pointer: str, parent: object) -> DiffResult:
    errors: list[str] = []
    additions: list[str] = []
    if not isinstance(old, dict) or not isinstance(new, dict):
        return _diff_values(old, new, pointer), []
    required = parent.get("required") if isinstance(parent, dict) else ()
    for name in sorted(old.keys() | new.keys()):
        child = _child_pointer(pointer, name)
        if name not in old:
            blocked = isinstance(required, list) and name in required
            if blocked or isinstance(parent, dict) and _COMPOSITIONS.intersection(parent):
                errors.append(f"{child}: cannot prove new property is optional in baseline")
            elif isinstance(new[name], dict):
                additions.append(child)
            else:
                errors.append(f"{child}: added schema must be an object")
        elif name not in new:
            errors.extend(_diff_values({name: old[name]}, {}, pointer))
        elif parent is None:
            errors.extend(_diff_values(old[name], new[name], child))
        else:
            nested_errors, nested_additions = _additive_schema_diff(old[name], new[name], child)
            errors.extend(nested_errors)
            additions.extend(nested_additions)
    return errors, additions


def _additive_schema_diff(old: object, new: object, pointer: str = "") -> DiffResult:
    if canonical_bytes(old) == canonical_bytes(new):
        return [], []
    if not isinstance(old, dict) or not isinstance(new, dict):
        return _diff_values(old, new, pointer), []
    errors: list[str] = []
    additions: list[str] = []
    for key in sorted(old.keys() | new.keys()):
        child = _child_pointer(pointer, key)
        if key not in old:
            if key in {"properties", "$defs"} and isinstance(new[key], dict) and new[key]:
                e, a = _map_diff({}, new[key], child, old if key == "properties" else None)
                errors.extend(e)
                additions.extend(a)
            else:
                errors.extend(_diff_values({}, {key: new[key]}, pointer))
        elif key not in new:
            errors.extend(_diff_values({key: old[key]}, {}, pointer))
        elif key in {"properties", "$defs"}:
            e, a = _map_diff(old[key], new[key], child, old if key == "properties" else None)
            errors.extend(e)
            additions.extend(a)
        else:
            errors.extend(_diff_values(old[key], new[key], child))
    return errors, additions


def _walk(value: object, p: str, schemas: SchemaMap, kind: str = "") -> object:
    cp = _child_pointer
    if kind == "s" and isinstance(value, dict):
        schemas[p] = value
        return {SCHEMA_MARKER: p}
    if isinstance(value, dict):
        map_context = kind[1:] if kind[:1] in {">", "%"} else None
        fields = OPENAPI_FIELDS.get(kind, {})
        out: dict[str, object] = {}
        for k, c in value.items():
            ctx = map_context or fields.get(k, "x")
            out[k] = c if kind[:1] != ">" and k[:2] == "x-" else _walk(c, cp(p, k), schemas, ctx)
        return out
    if kind.startswith("*") and isinstance(value, list):
        return [_walk(c, cp(p, i), schemas, kind[1:]) for i, c in enumerate(value)]
    return value


def _paths_diff(
    old: object, new: object, pointer: str, errors: list[str], additions: list[str]
) -> None:
    if not isinstance(old, dict) or not isinstance(new, dict):
        errors.extend(_diff_values(old, new, pointer))
        return
    for path in sorted(old.keys() | new.keys()):
        child = _child_pointer(pointer, path)
        if path not in old:
            if path.startswith("/") and isinstance(new[path], dict):
                additions.append(child)
                for method, operation in new[path].items():
                    if method in HTTP_OPERATIONS and not isinstance(operation, dict):
                        errors.extend(_diff_values({}, {method: operation}, child))
            else:
                errors.extend(_diff_values({}, {path: new[path]}, pointer))
        elif path not in new:
            errors.extend(_diff_values({path: old[path]}, {}, pointer))
        else:
            _path_item_diff(old[path], new[path], child, errors, additions)


def _path_item_diff(
    old: object, new: object, pointer: str, errors: list[str], additions: list[str]
) -> None:
    if not isinstance(old, dict) or not isinstance(new, dict):
        errors.extend(_diff_values(old, new, pointer))
        return
    for key in sorted(old.keys() | new.keys()):
        child = _child_pointer(pointer, key)
        if key not in old and key in HTTP_OPERATIONS and isinstance(new[key], dict):
            additions.append(child)
        elif key in old and key in new:
            errors.extend(_diff_values(old[key], new[key], child))
        elif key not in new:
            errors.extend(_diff_values({key: old[key]}, {}, pointer))
        else:
            errors.extend(_diff_values({}, {key: new[key]}, pointer))


def _component_group_diff(old: object, new: object, pointer: str) -> DiffResult:
    if not isinstance(old, dict) or not isinstance(new, dict):
        return _diff_values(old, new, pointer), []
    errors: list[str] = []
    additions: list[str] = []
    for name in sorted(old.keys() | new.keys()):
        entry = _child_pointer(pointer, name)
        if name not in old:
            if isinstance(new[name], dict):
                additions.append(entry)
            else:
                errors.extend(_diff_values({}, {name: new[name]}, pointer))
        elif name not in new:
            errors.extend(_diff_values({name: old[name]}, {}, pointer))
        else:
            errors.extend(_diff_values(old[name], new[name], entry))
    return errors, additions


def _components_diff(
    old: object, new: object, pointer: str, errors: list[str], additions: list[str]
) -> None:
    if not isinstance(old, dict) or not isinstance(new, dict):
        errors.extend(_diff_values(old, new, pointer))
        return
    for group in sorted(old.keys() | new.keys()):
        child = _child_pointer(pointer, group)
        if group not in OPENAPI_FIELDS["c"]:
            if group not in old:
                errors.extend(_diff_values({}, {group: new[group]}, pointer))
            elif group not in new:
                errors.extend(_diff_values({group: old[group]}, {}, pointer))
            else:
                errors.extend(_diff_values(old[group], new[group], child))
            continue
        found, added = _component_group_diff(old.get(group, {}), new.get(group, {}), child)
        errors.extend(found)
        additions.extend(added)


def _openapi_root_diff(
    old: dict[str, object], new: dict[str, object], errors: list[str], additions: list[str]
) -> None:
    for key in sorted(old.keys() | new.keys()):
        child = _child_pointer("", key)
        if key == "paths":
            _paths_diff(old.get(key, {}), new.get(key, {}), child, errors, additions)
        elif key == "components":
            _components_diff(old.get(key, {}), new.get(key, {}), child, errors, additions)
        elif key not in new:
            errors.extend(_diff_values({key: old[key]}, {}, ""))
        elif key not in old:
            errors.extend(_diff_values({}, {key: new[key]}, ""))
        else:
            errors.extend(_diff_values(old[key], new[key], child))


def _additive_openapi_diff(old: object, new: object) -> DiffResult:
    if not isinstance(old, dict) or not isinstance(new, dict):
        return _diff_values(old, new), []
    old_schemas: SchemaMap = {}
    new_schemas: SchemaMap = {}
    old_marked = _walk(old, "", old_schemas)
    new_marked = _walk(new, "", new_schemas)
    if not isinstance(old_marked, dict) or not isinstance(new_marked, dict):
        return _diff_values(old, new), []
    errors: list[str] = []
    additions: list[str] = []
    _openapi_root_diff(old_marked, new_marked, errors, additions)
    for pointer in sorted(old_schemas.keys() & new_schemas.keys()):
        schema_errors, schema_additions = _additive_schema_diff(
            old_schemas[pointer], new_schemas[pointer], pointer
        )
        errors.extend(schema_errors)
        additions.extend(schema_additions)
    return errors, additions


def _compare_additive(baseline: dict[str, Artifact], candidate: dict[str, Artifact]) -> DiffResult:
    errors: list[str] = []
    additions: list[str] = []
    for relative in sorted(baseline.keys() | candidate.keys()):
        if relative not in candidate:
            errors.append(f"{relative}: baseline artifact deleted")
        elif relative not in baseline:
            additions.append(f"{relative}: added artifact")
        else:
            kind = _artifact_kind(Path(relative))
            if kind == "schema":
                found, added = _additive_schema_diff(
                    baseline[relative].semantic, candidate[relative].semantic
                )
            elif kind == "openapi":
                found, added = _additive_openapi_diff(
                    baseline[relative].semantic, candidate[relative].semantic
                )
            else:
                found = _diff_values(baseline[relative].semantic, candidate[relative].semantic)
                added = []
            errors.extend(f"{relative}: {error}" for error in found)
            additions.extend(f"{relative}: {addition}" for addition in added)
    return errors, additions


def _check(contracts: Path, baseline: Path | None) -> tuple[int, list[str], list[str], str]:
    artifacts, errors = _read_artifacts(contracts)
    if errors:
        return len(artifacts), errors, [], "frozen-v1"
    policy = "frozen-v1"
    additions: list[str] = []
    try:
        policy, frozen = _load_manifest(contracts)
        errors.extend(_compare_manifest(artifacts, frozen))
    except CompatibilityError as error:
        errors.append(str(error))
    if baseline is not None:
        try:
            old_artifacts, old_errors = _read_artifacts(baseline)
            errors.extend(old_errors)
            if policy == "additive-v1":
                found, additions = _compare_additive(old_artifacts, artifacts)
                errors.extend(found)
            else:
                errors.extend(_compare_baseline(old_artifacts, artifacts))
        except CompatibilityError as error:
            errors.append(str(error))
    return len(artifacts), errors, additions, policy


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--contracts",
        type=Path,
        default=PROJECT_ROOT / "contracts",
        help="candidate contracts directory (default: repository contracts)",
    )
    parser.add_argument(
        "--baseline", type=Path, help="optional previous contracts directory for JSON pointer diffs"
    )
    args = parser.parse_args(argv)
    try:
        count, errors, additions, policy = _check(args.contracts, args.baseline)
    except CompatibilityError as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 1
    for error in errors:
        print(f"ERROR {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"OK {count} contract artifacts match compatibility-v1.json")
    if args.baseline is not None and policy == "additive-v1":
        summary = f": {'; '.join(additions)}" if additions else ""
        print(f"COMPATIBLE additive-v1 additions={len(additions)}{summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
