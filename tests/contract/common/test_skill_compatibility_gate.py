from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml
from pytest_bdd import given, scenarios, then, when

from ars.contracts.canonicalization import canonical_bytes

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = PROJECT_ROOT / "scripts/check_contract_compatibility.py"
CONTRACTS = PROJECT_ROOT / "contracts"
SCHEMA = "common/example.schema.json"
GOLDEN = "common/golden/sample.golden.json"
OPENAPI = "openapi/skill.yaml"
README = "plugin-spi/skill/README.md"
DIALECT = "https://json-schema.org/draft/2020-12/schema"
ANNOTATIONS = frozenset({"title", "description", "$comment", "examples"})
EXPECTED_ARTIFACT_COUNT = 21

scenarios("../../../features/contract/compatibility_gate.feature")


def _run(contracts: Path, baseline: Path | None = None) -> subprocess.CompletedProcess[str]:
    args = [sys.executable, str(SCRIPT), "--contracts", str(contracts)]
    if baseline is not None:
        args += ["--baseline", str(baseline)]
    return subprocess.run(
        args, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30, check=False
    )


def _load(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    return yaml.safe_load(text) if path.suffix == ".yaml" else json.loads(text)


def _write(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix == ".yaml":
        path.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")
    elif isinstance(value, str):
        path.write_text(value, encoding="utf-8")
    else:
        path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _project(value: object) -> object:
    if isinstance(value, dict):
        return {k: _project(v) for k, v in value.items() if k not in ANNOTATIONS}
    if isinstance(value, list):
        return [_project(v) for v in value]
    return value


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def _freeze(root: Path, policy: str | None = "additive-v1") -> None:
    artifacts: dict[str, str] = {}
    for relative in (SCHEMA, GOLDEN, OPENAPI, README):
        path = root / relative
        if not path.exists():
            continue
        if relative == SCHEMA:
            value = _project(_load(path))
        elif relative == README:
            text = path.read_text(encoding="utf-8")
            value = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"
        else:
            value = _load(path)
        artifacts[relative] = _digest(value)
    manifest: dict[str, object] = {"format_version": 1}
    if policy is not None:
        manifest["compatibility_policy"] = policy
    manifest["artifacts"] = dict(sorted(artifacts.items()))
    _write(root / "common/compatibility-v1.json", manifest)


# fmt: off
def _schema() -> dict[str, Any]:
    return {
        "$schema": DIALECT, "title": "Example", "type": "object", "additionalProperties": False,
        "required": ["id", "k", "tags", "d"],
        "properties": {
            "id": {"type": "string", "pattern": "^[a-z]+$", "maxLength": 20},
            "k": {"type": "string", "enum": ["one", "two"]},
            "tags": {"type": "array", "items": {"type": "string"}},
            "nested": {"type": "object", "properties": {"name": {"type": "string"}}},
            "fixed": {"type": "object", "const": {"a": 1}},
            "r": {"$ref": "#/$defs/R"},
        },
        "allOf": [{"if": {"properties": {"k": {"const": "one"}}},
                   "then": {"properties": {"id": {"minLength": 1}}}}, {"required": ["extra"]}],
        "$defs": {"Existing": {"type": "string"}, "R": {"required": ["d"]}},
    }


def _openapi() -> dict[str, Any]:
    return {
        "openapi": "3.1.0", "info": {"title": "Compatibility fixture", "version": "1.0.0"},
        "paths": {"/widgets": {"get": {
            "summary": "List widgets",
            "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "ok", "headers": {"x-a": {"schema": {}}},
            "content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/W"},
                "example": {"schema": {"a": 1}}}}}},
        }}},
        "security": [{"schema": []}],
        "components": {
            "securitySchemes": {"schema": {"type": "http", "scheme": "bearer"}},
            "schemas": {"W": {"type": "object", "additionalProperties": False,
                                 "required": ["i"], "properties": {"i": {"type": "string"}}}},
        },
    }


def _write_base(root: Path, readme: bool = True) -> None:
    _write(root / SCHEMA, _schema())
    _write(root / GOLDEN, {"value": 1})
    _write(root / OPENAPI, _openapi())
    if readme:
        _write(root / README, "line one\nline two\n")
    _freeze(root, "frozen-v1")


def _candidate(tmp: Path, name: str, readme: bool = True) -> tuple[Path, Path]:
    baseline = tmp / f"{name}-base"
    candidate = tmp / f"{name}-cand"
    _write_base(baseline, readme)
    shutil.copytree(baseline, candidate)
    return baseline, candidate


def _at(document: Any, tokens: list[str]) -> Any:
    for token in tokens:
        document = document[int(token)] if isinstance(document, list) else document[token]
    return document


def _mutate(root: Path, relative: str, action: tuple[Any, ...]) -> None:
    path = root / relative
    if action[0] == "text":
        _write(path, action[1])
        return
    document = _load(path)
    op, pointer, *rest = action
    tokens = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]
    if op == "append":
        _at(document, tokens).append(rest[0])
    else:
        parent = _at(document, tokens[:-1])
        last = int(tokens[-1]) if isinstance(parent, list) else tokens[-1]
        if op == "set":
            parent[last] = rest[0]
        else:
            del parent[last]
    _write(path, document)
# fmt: on


@given(
    "baseline and candidate contract trees with valid additive changes",
    target_fixture="valid_context",
)
def valid_cases(tmp_path: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    baseline, candidate = _candidate(tmp_path, "schema-add")
    actions = (
        ("set", "/title", "Changed annotation"),
        ("set", "/properties/nested/properties/label", {"type": "string"}),
        ("set", "/$defs/Added", {"type": "number"}),
    )
    for action in actions:
        _mutate(candidate, SCHEMA, action)
    _mutate(candidate, README, ("text", "line one\r\nline two\r\n\r\n"))
    _freeze(candidate)
    cases.append(
        {
            "name": "schema",
            "baseline": baseline,
            "candidate": candidate,
            "count": 4,
            "summary": ["additions=2", "properties/nested", "$defs/Added"],
        }
    )
    baseline, candidate = _candidate(tmp_path, "openapi-add")
    actions = (
        ("set", "/paths/~1health", {"get": {"responses": {"204": {"description": "ok"}}}}),
        ("set", "/paths/~1widgets/post", {"responses": {"201": {"description": "created"}}}),
        ("set", "/components/schemas/W/properties/optional", {"type": "string"}),
        ("set", "/components/schemas/W/$defs", {"Identifier": {"type": "string"}}),
        ("set", "/components/schemas/Extra", {"type": "string"}),
        ("set", _HEADER_SCHEMA, {"properties": {"optional": {"type": "string"}}}),
    )
    for action in actions:
        _mutate(candidate, OPENAPI, action)
    _freeze(candidate)
    cases.append(
        {
            "name": "openapi",
            "baseline": baseline,
            "candidate": candidate,
            "count": 4,
            "summary": ["additions=6", "/paths/~1health", "schemas/Extra"],
        }
    )
    baseline, candidate = _candidate(tmp_path, "added-artifact", readme=False)
    _write(candidate / README, "new frozen SPI\n")
    _freeze(candidate)
    cases.append(
        {
            "name": "added",
            "baseline": baseline,
            "candidate": candidate,
            "count": 4,
            "summary": ["additions=1", README],
        }
    )
    cases.append(
        {
            "name": "repository",
            "baseline": None,
            "candidate": CONTRACTS,
            "count": 21,
            "summary": None,
        }
    )
    return {"cases": cases}


@when("valid additive candidates are checked")
def checked_valid(valid_context: dict[str, Any]) -> None:
    valid_context["results"] = [
        (case, _run(case["candidate"], case["baseline"])) for case in valid_context["cases"]
    ]


@then("compatible additions are reported without rejecting the candidate")
def compatible_reported(valid_context: dict[str, Any]) -> None:
    manifest = json.loads((CONTRACTS / "common/compatibility-v1.json").read_text(encoding="utf-8"))
    assert manifest["compatibility_policy"] == "additive-v1"
    assert len(manifest["artifacts"]) == EXPECTED_ARTIFACT_COUNT
    for case, result in valid_context["results"]:
        output = result.stdout + result.stderr
        assert result.returncode == 0, (case["name"], output)
        assert output.startswith(
            f"OK {case['count']} contract artifacts match compatibility-v1.json"
        ), output
        if case["summary"] is None:
            assert "COMPATIBLE" not in output
        else:
            assert "COMPATIBLE additive-v1" in output, (case["name"], output)
            assert all(fragment in output for fragment in case["summary"]), (case["name"], output)


# fmt: off
_HEADER_SCHEMA = "/paths/~1widgets/get/responses/200/headers/x-a/schema"
_REF_PATH = ("/paths/~1widgets/get/responses/200/content/application~1json/schema/$ref")
_EX = ("/paths/~1widgets/get/responses/200/content/application~1json/example/schema")
_DESTRUCTIVE = [
    ("delete-property", SCHEMA, ("del", "/properties/id"), "/properties/id"),
    ("type", SCHEMA, ("set", "/properties/id/type", "integer"), "/properties/id/type"),
    ("required-add", SCHEMA, ("append", "/required", "nested"), "/required/4"),
    ("required-remove", SCHEMA, ("del", "/required/0"), "/required/0"),
    ("direct", SCHEMA, ("set", "/properties/d", {"type": "string"}), "/properties/d"),
    ("allof", SCHEMA, ("set", "/properties/extra", {"type": "string"}), "/properties/extra"),
    ("rq", SCHEMA, ("set", "/properties/r/properties", {"d": {}}), "/properties/r/properties/d"),
    ("enum", SCHEMA, ("append", "/properties/k/enum", "three"), "/properties/k/enum/2"),
    ("constraint", SCHEMA, ("set", "/properties/id/pattern", "^[0-9]+$"), "/properties/id/pattern"),
    ("additional", SCHEMA, ("set", "/additionalProperties", True), "/additionalProperties"),
    ("i", SCHEMA, ("set", "/properties/tags/items/type", "integer"), "/properties/tags/items/type"),
    ("c", SCHEMA, ("set", "/allOf/0/if/properties/k/const", "x"), "/allOf/0/if/properties/k/const"),
    ("const-map", SCHEMA, ("set", "/properties/fixed/const/properties", {"b": {"type": "string"}}),
     "/properties/fixed/const/properties"),
    ("existing-defs", SCHEMA, ("set", "/$defs/Existing/type", "integer"), "/$defs/Existing"),
    ("remove-operation", OPENAPI, ("del", "/paths/~1widgets/get"), "/paths/~1widgets/get"),
    ("change-parameter", OPENAPI, ("set", "/paths/~1widgets/get/parameters/0/required", True),
     "/paths/~1widgets/get/parameters/0/required"),
    ("remove-prop", OPENAPI, ("del", "/components/schemas/W/properties/i"),
     "/components/schemas/W/properties/i"),
    ("component-schema", OPENAPI, ("set", "/components/securitySchemes/schema/properties",
     {"b": {"type": "string"}}), "/components/securitySchemes/schema/properties"),
    ("invalid-path", OPENAPI, ("set", "/paths/~1bad", []), "/paths/~1bad"),
    ("ex", OPENAPI, ("set", _EX + "/properties", {"b": {"type": "string"}}), _EX + "/properties"),
    ("ref", OPENAPI, ("set", _REF_PATH, "#/components/schemas/Other"), _REF_PATH),
    ("golden", GOLDEN, ("set", "/value", 2), "/value"),
    ("spi", README, ("text", "line one\nchanged\n"), ": /: value changed from"),
]
# fmt: on


@given("baseline contract trees and destructive mutations", target_fixture="bad_context")
def bad_cases(tmp_path: Path) -> dict[str, Any]:
    root = tmp_path / "destructive"
    _write_base(root)
    cases = []
    for name, relative, action, pointer in _DESTRUCTIVE:
        candidate = tmp_path / f"bad-{name}"
        shutil.copytree(root, candidate)
        _mutate(candidate, relative, action)
        _freeze(candidate)
        cases.append((name, root, candidate, pointer))
    return {"cases": cases}


@when("destructive candidates are checked")
def checked_bad(bad_context: dict[str, Any]) -> None:
    bad_context["results"] = [
        (name, pointer, _run(candidate, baseline))
        for name, baseline, candidate, pointer in bad_context["cases"]
    ]


@then("every destructive mutation fails with its artifact and pointer")
def destructive_rejected(bad_context: dict[str, Any]) -> None:
    for name, pointer, result in bad_context["results"]:
        output = result.stdout + result.stderr
        assert result.returncode == 1, (name, output)
        assert any(artifact in output for artifact in (SCHEMA, OPENAPI, GOLDEN, README)), (
            name,
            output,
        )
        assert pointer in output, (name, pointer, output)


@given("malformed or unsafe contract artifacts", target_fixture="encoding_context")
def encoding_cases(tmp_path: Path) -> dict[str, Any]:
    root = tmp_path / "encoding"
    _write_base(root)
    documents = {
        "empty": ("", "empty YAML document"),
        "syntax": ("openapi: [\n", "invalid YAML"),
        "duplicate": (
            "openapi: 3.1.0\npaths: {}\npaths: {}\n",
            "duplicate YAML mapping key 'paths'",
        ),
        "numeric-key": ("openapi: 3.1.0\npaths: {}\n1: value\n", "mapping keys must be strings"),
        "nested-key": (
            "openapi: 3.1.0\npaths: {}\n? [a, b]\n: value\n",
            "mapping keys must be strings",
        ),
        "alias": ("base: &a [x, x]\nother: *a\n", "YAML aliases are not supported"),
    }
    cases = []
    for name, (content, expected) in documents.items():
        candidate = tmp_path / f"encoding-{name}"
        shutil.copytree(root, candidate)
        (candidate / OPENAPI).write_text(content, encoding="utf-8")
        cases.append((name, candidate, expected))
    return {"cases": cases}


@when("malformed documents are checked")
def checked_encoding(encoding_context: dict[str, Any]) -> None:
    encoding_context["results"] = [
        (name, expected, _run(path)) for name, path, expected in encoding_context["cases"]
    ]


@then("each invalid encoding is rejected at its artifact")
def encoding_rejected(encoding_context: dict[str, Any]) -> None:
    for name, expected, result in encoding_context["results"]:
        output = result.stdout + result.stderr
        assert result.returncode == 1, (name, output)
        assert f"{OPENAPI}: {expected}" in output, (name, expected, output)


@given("legacy or added-artifact compatibility scenarios", target_fixture="policy_context")
def policy_cases(tmp_path: Path) -> dict[str, Any]:
    cases = []
    optional = ("set", "/properties/optional", {"type": "string"})
    for name, action, policy, needle, expected in (
        ("frozen", optional, "frozen-v1", "/properties/optional", 1),
        ("missing-policy", optional, None, "/properties/optional", 1),
        ("unknown-policy", None, "semver-v2", "/compatibility_policy", 1),
    ):
        baseline, candidate = _candidate(tmp_path, name)
        if action is not None:
            _mutate(candidate, SCHEMA, action)
        _freeze(candidate, policy)
        cases.append((name, baseline, candidate, needle, expected))
    baseline, candidate = _candidate(tmp_path, "unfrozen", readme=False)
    _write(candidate / README, "unfrozen\n")
    cases.append(("unfrozen", baseline, candidate, "artifact is not frozen", 1))
    baseline, candidate = _candidate(tmp_path, "deleted")
    (candidate / README).unlink()
    _freeze(candidate)
    cases.append(("deleted", baseline, candidate, "baseline artifact deleted", 1))
    return {"cases": cases}


@when("policy and artifact boundaries are checked")
def checked_policy(policy_context: dict[str, Any]) -> None:
    policy_context["results"] = [
        (name, needle, expected, _run(candidate, baseline))
        for name, baseline, candidate, needle, expected in policy_context["cases"]
    ]


@then("only frozen supported additions are accepted")
def policy_checked(policy_context: dict[str, Any]) -> None:
    for name, needle, expected, result in policy_context["results"]:
        output = result.stdout + result.stderr
        assert result.returncode == expected, (name, output)
        if needle is not None:
            assert needle in output, (name, needle, output)
