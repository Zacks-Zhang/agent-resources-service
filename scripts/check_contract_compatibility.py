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

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.schema import ContractSchemaError, validate_schema_definition

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = Path("common/compatibility-v1.json")
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
MAX_DISPLAY_LENGTH = 100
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


def _artifact_kind(relative_path: Path) -> str | None:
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
