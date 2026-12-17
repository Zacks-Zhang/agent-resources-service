"""Validate frozen contract semantics without modifying contract artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.schema import ContractSchemaError, validate_schema_definition

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = Path("common/compatibility-v1.json")
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
MAX_DISPLAY_LENGTH = 100
SKILL_OPENAPI_PATH = "openapi/skill.yaml"
SKILL_SPI_PATH = "plugin-spi/skill/README.md"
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


def _check_yaml_duplicate_keys(root: Node) -> None:
    stack: list[Node] = [root]
    visited: set[int] = set()
    while stack:
        node = stack.pop()
        if id(node) in visited:
            continue
        visited.add(id(node))
        if isinstance(node, MappingNode):
            seen: set[tuple[str, str]] = set()
            for key_node, value_node in node.value:
                if not isinstance(key_node, ScalarNode):
                    raise ValueError("YAML mapping keys must be scalars")
                identity = (key_node.tag, key_node.value)
                if identity in seen:
                    raise ValueError(f"duplicate object key {key_node.value!r}")
                seen.add(identity)
                stack.extend((key_node, value_node))
        elif isinstance(node, SequenceNode):
            stack.extend(node.value)


def _load_yaml(path: Path, display_path: str) -> object:
    try:
        text = path.read_text(encoding="utf-8")
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        if node is None:
            raise ValueError("YAML document is empty")
        _check_yaml_duplicate_keys(node)
        return _normalize_yaml(yaml.safe_load(text))
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError) as error:
        raise CompatibilityError(f"{display_path}: {error}") from error


def _normalize_yaml(value: object) -> object:
    if isinstance(value, dict):
        normalized: dict[str, object] = {}
        for key, child in value.items():
            if isinstance(key, (dict, list)):
                raise ValueError("YAML mapping keys must be scalar")
            text_key = str(key)
            if text_key in normalized:
                raise ValueError(f"duplicate object key {text_key!r}")
            normalized[text_key] = _normalize_yaml(child)
        return normalized
    if isinstance(value, list):
        return [_normalize_yaml(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ValueError(f"unsupported YAML value type: {type(value).__name__}")


def _collapse_whitespace(text: str) -> str:
    return " ".join(text.split())


def _table_block(stripped: str) -> tuple[bool, dict[str, object] | None]:
    if not stripped.startswith("|") or not stripped.endswith("|"):
        return False, None
    cells = [_collapse_whitespace(cell) for cell in stripped.strip("|").split("|")]
    if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
        return True, None
    return True, {"kind": "table_row", "cells": cells}


def _list_block(line: str) -> dict[str, object] | None:
    bullet = re.fullmatch(r"\s*[-*]\s+(.+)", line)
    ordered = re.fullmatch(r"\s*\d+\.\s+(.+)", line)
    match = bullet or ordered
    if match is None:
        return None
    return {"kind": "list_item", "text": _collapse_whitespace(match.group(1))}


def _structured_block(line: str) -> tuple[bool, dict[str, object] | None]:
    stripped = line.strip()
    is_table, table_block = _table_block(stripped)
    if is_table:
        return True, table_block
    list_block = _list_block(line)
    if list_block is not None:
        return True, list_block
    return False, None


def _markdown_semantic(text: str) -> list[dict[str, object]]:
    """把 SPI README 归一化为标题、段落、列表与表格语义块。"""

    blocks: list[dict[str, object]] = []
    paragraph: list[str] = []
    in_code = False

    def flush_paragraph() -> None:
        if paragraph:
            blocks.append({"kind": "paragraph", "text": _collapse_whitespace(" ".join(paragraph))})
            paragraph.clear()

    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw_line.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            flush_paragraph()
            in_code = not in_code
            blocks.append({"kind": "code_fence", "marker": stripped})
            continue
        if in_code:
            blocks.append({"kind": "code_line", "text": line})
            continue
        if not stripped:
            flush_paragraph()
            continue
        heading = re.fullmatch(r"(#{1,6})\s+(.+)", stripped)
        if heading is not None:
            flush_paragraph()
            blocks.append(
                {
                    "kind": "heading",
                    "level": len(heading.group(1)),
                    "text": _collapse_whitespace(heading.group(2)),
                }
            )
            continue
        consumed, structured_block = _structured_block(line)
        if consumed:
            flush_paragraph()
            if structured_block is not None:
                blocks.append(structured_block)
            continue
        paragraph.append(stripped)
    flush_paragraph()
    return blocks


def _load_text(path: Path, display_path: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CompatibilityError(f"{display_path}: {error}") from error


def _artifact_kind(relative_path: Path) -> str | None:
    if relative_path.name.endswith(".schema.json"):
        return "schema"
    if relative_path.name.endswith(".golden.json"):
        return "golden"
    if relative_path.name.endswith(".json") and "golden" in relative_path.parts[:-1]:
        return "golden"
    if relative_path.as_posix() == SKILL_OPENAPI_PATH:
        return "openapi"
    if relative_path.as_posix() == SKILL_SPI_PATH:
        return "spi"
    return None


def _collect_paths(root: Path) -> dict[str, Path]:
    if not root.is_dir():
        raise CompatibilityError(f"{root}: contracts directory does not exist")
    artifacts: dict[str, Path] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative_path = path.relative_to(root)
        if _artifact_kind(relative_path) is not None:
            artifacts[relative_path.as_posix()] = path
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


def _validate_openapi(value: object, relative: str) -> None:
    if not isinstance(value, dict):
        raise CompatibilityError(f"{relative}: OpenAPI root must be an object")
    version = value.get("openapi")
    if not isinstance(version, str) or not version.startswith("3.1"):
        raise CompatibilityError(f"{relative}: /openapi must declare OpenAPI 3.1")
    if not isinstance(value.get("paths"), dict) or not isinstance(value.get("components"), dict):
        raise CompatibilityError(f"{relative}: /paths and /components must be objects")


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
                _validate_openapi(value, relative)
            elif kind == "spi":
                value = _markdown_semantic(_load_text(path, relative))
            else:
                value = _load_json(path, relative)
                if kind == "schema":
                    _validate_schema(value, relative)
                    value = _project_schema(value)
            artifacts[relative] = Artifact(value, _digest(value))
        except CompatibilityError as error:
            errors.append(str(error))
        except (TypeError, ValueError) as error:
            errors.append(f"{relative}: {error}")
    return artifacts, errors


def _load_manifest(root: Path) -> dict[str, str]:
    display_path = MANIFEST_PATH.as_posix()
    manifest = _load_json(root / MANIFEST_PATH, display_path)
    if not isinstance(manifest, dict):
        raise CompatibilityError(f"{display_path}: manifest root must be an object")
    version = manifest.get("format_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != 1:
        raise CompatibilityError(f"{display_path}: /format_version must be 1")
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
    return frozen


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


def _check(contracts: Path, baseline: Path | None) -> tuple[int, list[str]]:
    artifacts, errors = _read_artifacts(contracts)
    if errors:
        return len(artifacts), errors
    try:
        frozen = _load_manifest(contracts)
        errors.extend(_compare_manifest(artifacts, frozen))
    except CompatibilityError as error:
        errors.append(str(error))
    if baseline is not None:
        try:
            old_artifacts, old_errors = _read_artifacts(baseline)
            errors.extend(old_errors)
            errors.extend(_compare_baseline(old_artifacts, artifacts))
        except CompatibilityError as error:
            errors.append(str(error))
    return len(artifacts), errors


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
        count, errors = _check(args.contracts, args.baseline)
    except CompatibilityError as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 1
    for error in errors:
        print(f"ERROR {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"OK {count} contract artifacts match compatibility-v1.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
