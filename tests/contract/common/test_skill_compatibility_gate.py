from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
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
    arguments = [sys.executable, str(SCRIPT), "--contracts", str(contracts)]
    if baseline is not None:
        arguments.extend(["--baseline", str(baseline)])
    return subprocess.run(
        arguments, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30, check=False
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _write_yaml(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")


def _read_document(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    return yaml.safe_load(text) if path.suffix == ".yaml" else json.loads(text)


def _write_document(path: Path, value: object) -> None:
    if path.suffix == ".yaml":
        _write_yaml(path, value)
    else:
        _write_json(path, value)


def _project_schema(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: _project_schema(child) for key, child in value.items() if key not in ANNOTATIONS
        }
    if isinstance(value, list):
        return [_project_schema(item) for item in value]
    return value


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def _normalize_markdown(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"


def _freeze(root: Path, policy: str | None = "additive-v1") -> None:
    artifacts: dict[str, str] = {}
    schema = root / SCHEMA
    if schema.exists():
        artifacts[SCHEMA] = _digest(_project_schema(json.loads(schema.read_text())))
    golden = root / GOLDEN
    if golden.exists():
        artifacts[GOLDEN] = _digest(json.loads(golden.read_text()))
    openapi = root / OPENAPI
    if openapi.exists():
        artifacts[OPENAPI] = _digest(yaml.safe_load(openapi.read_text()))
    readme = root / README
    if readme.exists():
        artifacts[README] = _digest(_normalize_markdown(readme.read_text()))
    manifest: dict[str, object] = {"format_version": 1}
    if policy is not None:
        manifest["compatibility_policy"] = policy
    manifest["artifacts"] = dict(sorted(artifacts.items()))
    _write_json(root / "common/compatibility-v1.json", manifest)


def _base_schema() -> dict[str, Any]:
    return {
        "$schema": DIALECT,
        "title": "Example",
        "type": "object",
        "additionalProperties": False,
        "required": ["id", "kind", "tags"],
        "properties": {
            "id": {"type": "string", "pattern": "^[a-z]+$", "maxLength": 20},
            "kind": {"type": "string", "enum": ["one", "two"]},
            "tags": {"type": "array", "items": {"type": "string"}},
            "nested": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
            },
        },
        "allOf": [
            {
                "if": {"properties": {"kind": {"const": "one"}}},
                "then": {"properties": {"id": {"minLength": 1}}},
            }
        ],
        "$defs": {"Existing": {"type": "string"}},
    }


def _base_openapi() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Compatibility fixture", "version": "1.0.0"},
        "paths": {
            "/widgets": {
                "get": {
                    "summary": "List widgets",
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Widget"}
                                }
                            },
                        }
                    },
                }
            }
        },
        "security": [{"bearer": []}],
        "components": {
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "schemas": {
                "Widget": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id"],
                    "properties": {"id": {"type": "string"}},
                }
            },
        },
    }


def _write_base(root: Path, *, include_readme: bool = True, policy: str = "frozen-v1") -> None:
    _write_json(root / SCHEMA, _base_schema())
    _write_json(root / GOLDEN, {"value": 1})
    _write_yaml(root / OPENAPI, _base_openapi())
    if include_readme:
        path = root / README
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("line one\nline two\n", encoding="utf-8")
    _freeze(root, policy)


def _candidate(tmp_path: Path, name: str, *, include_readme: bool = True) -> tuple[Path, Path]:
    baseline = tmp_path / f"{name}-baseline"
    candidate = tmp_path / f"{name}-candidate"
    _write_base(baseline, include_readme=include_readme)
    shutil.copytree(baseline, candidate)
    return baseline, candidate


def _edit(root: Path, relative: str, edit: Callable[[Any], None]) -> None:
    path = root / relative
    document = _read_document(path)
    edit(document)
    _write_document(path, document)


def _add_schema_additions(document: Any) -> None:
    document["title"] = "Changed annotation"
    document["properties"]["optional"] = {"type": "string"}
    document["properties"]["nested"]["properties"]["label"] = {"type": "string"}
    document["$defs"]["Added"] = {"type": "number"}


def _add_openapi_additions(document: Any) -> None:
    document["paths"]["/health"] = {"get": {"responses": {"204": {"description": "ok"}}}}
    document["paths"]["/widgets"]["post"] = {"responses": {"201": {"description": "created"}}}
    widget = document["components"]["schemas"]["Widget"]
    widget["properties"]["optional"] = {"type": "string"}
    widget["$defs"] = {"Identifier": {"type": "string"}}
    document["components"]["schemas"]["Extra"] = {"type": "string"}


def _build_valid_cases(tmp_path: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    baseline, candidate = _candidate(tmp_path, "schema-additive")
    _edit(candidate, SCHEMA, _add_schema_additions)
    (candidate / README).write_text("line one\r\nline two\r\n\r\n", encoding="utf-8")
    _freeze(candidate)
    cases.append(
        {
            "name": "schema",
            "baseline": baseline,
            "candidate": candidate,
            "count": 4,
            "summary": ["additions=3", "properties/optional", "$defs/Added"],
        }
    )
    baseline, candidate = _candidate(tmp_path, "openapi-additive")
    _edit(candidate, OPENAPI, _add_openapi_additions)
    _freeze(candidate)
    cases.append(
        {
            "name": "openapi",
            "baseline": baseline,
            "candidate": candidate,
            "count": 4,
            "summary": ["additions=5", "/paths/~1health", "schemas/Extra"],
        }
    )
    baseline, candidate = _candidate(tmp_path, "added-artifact", include_readme=False)
    path = candidate / README
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("new frozen SPI\n", encoding="utf-8")
    _freeze(candidate)
    cases.append(
        {
            "name": "added-artifact",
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
    return cases


@given(
    "baseline and candidate contract trees with valid additive changes",
    target_fixture="valid_context",
)
def valid_cases(tmp_path: Path) -> dict[str, Any]:
    return {"cases": _build_valid_cases(tmp_path)}


@when("valid additive candidates are checked")
def checked_valid(valid_context: dict[str, Any]) -> None:
    valid_context["results"] = [
        (case, _run(case["candidate"], case["baseline"])) for case in valid_context["cases"]
    ]


@then("compatible additions are reported without rejecting the candidate")
def compatible_reported(valid_context: dict[str, Any]) -> None:
    manifest = json.loads((CONTRACTS / "common/compatibility-v1.json").read_text())
    assert manifest["compatibility_policy"] == "additive-v1"
    assert len(manifest["artifacts"]) == EXPECTED_ARTIFACT_COUNT
    for case, result in valid_context["results"]:
        output = _output(result)
        assert result.returncode == 0, (case["name"], output)
        assert output.startswith(
            f"OK {case['count']} contract artifacts match compatibility-v1.json"
        ), (case["name"], output)
        if case["summary"] is None:
            assert "COMPATIBLE" not in output
        else:
            assert "COMPATIBLE additive-v1" in output, (case["name"], output)
            for fragment in case["summary"]:
                assert fragment in output, (case["name"], fragment, output)


def _mutation_cases() -> list[tuple[str, str, Callable[[Any], None], str]]:
    return [
        ("delete-property", SCHEMA, lambda d: d["properties"].pop("id"), "/properties/id"),
        (
            "type-change",
            SCHEMA,
            lambda d: d["properties"]["id"].update(type="integer"),
            "/properties/id/type",
        ),
        ("required-add", SCHEMA, lambda d: d["required"].append("nested"), "/required/3"),
        ("required-remove", SCHEMA, lambda d: d["required"].pop(0), "/required/0"),
        (
            "enum-change",
            SCHEMA,
            lambda d: d["properties"]["kind"]["enum"].append("three"),
            "/properties/kind/enum/2",
        ),
        (
            "constraint-change",
            SCHEMA,
            lambda d: d["properties"]["id"].update(pattern="^[0-9]+$"),
            "/properties/id/pattern",
        ),
        (
            "additional-properties",
            SCHEMA,
            lambda d: d.update(additionalProperties=True),
            "/additionalProperties",
        ),
        (
            "items-change",
            SCHEMA,
            lambda d: d["properties"]["tags"]["items"].update(type="integer"),
            "/properties/tags/items/type",
        ),
        (
            "conditional-change",
            SCHEMA,
            lambda d: d["allOf"][0]["if"]["properties"]["kind"].update(const="two"),
            "/allOf/0/if/properties/kind/const",
        ),
        (
            "existing-defs-change",
            SCHEMA,
            lambda d: d["$defs"]["Existing"].update(type="integer"),
            "/$defs/Existing",
        ),
        (
            "remove-operation",
            OPENAPI,
            lambda d: d["paths"]["/widgets"].pop("get"),
            "/paths/~1widgets/get",
        ),
        (
            "change-parameter",
            OPENAPI,
            lambda d: d["paths"]["/widgets"]["get"]["parameters"][0].update(required=True),
            "/paths/~1widgets/get/parameters/0/required",
        ),
        (
            "remove-openapi-property",
            OPENAPI,
            lambda d: d["components"]["schemas"]["Widget"]["properties"].pop("id"),
            "/components/schemas/Widget/properties/id",
        ),
        (
            "change-required",
            OPENAPI,
            lambda d: d["components"]["schemas"]["Widget"]["required"].append("name"),
            "/components/schemas/Widget/required/1",
        ),
        ("invalid-new-path", OPENAPI, lambda d: d["paths"].update({"/bad": []}), "/paths/~1bad"),
        (
            "invalid-new-component",
            OPENAPI,
            lambda d: d["components"]["schemas"].update(Bad=[]),
            "/components/schemas/Bad",
        ),
        ("golden-change", GOLDEN, lambda d: d.update(value=2), "/value"),
        ("spi-change", README, lambda d: None, "/"),
    ]


def _change_ref(document: Any) -> None:
    document["paths"]["/widgets"]["get"]["responses"]["200"]["content"]["application/json"][
        "schema"
    ]["$ref"] = "#/components/schemas/Other"


@given("baseline contract trees and destructive mutations", target_fixture="bad_context")
def bad_cases(tmp_path: Path) -> dict[str, Any]:
    root = tmp_path / "destructive"
    _write_base(root)
    cases: list[tuple[str, Path, Path, str]] = []
    for name, relative, mutate, pointer in _mutation_cases():
        candidate = tmp_path / f"bad-{name}"
        shutil.copytree(root, candidate)
        if relative == README:
            (candidate / README).write_text("line one\nchanged\n", encoding="utf-8")
        else:
            _edit(candidate, relative, mutate)
        _freeze(candidate)
        cases.append((name, root, candidate, pointer))
    ref_candidate = tmp_path / "bad-ref"
    shutil.copytree(root, ref_candidate)
    _edit(ref_candidate, OPENAPI, _change_ref)
    _freeze(ref_candidate)
    cases.append(
        ("change-ref", root, ref_candidate, "responses/200/content/application~1json/schema/$ref")
    )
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
        output = _output(result)
        assert result.returncode == 1, (name, output)
        assert (
            "common/example.schema.json" in output
            or "openapi/skill.yaml" in output
            or "common/golden/sample.golden.json" in output
            or README in output
        ), (name, output)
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
    }
    cases: list[tuple[str, Path, str]] = []
    for name, (content, expected) in documents.items():
        candidate = tmp_path / f"encoding-{name}"
        shutil.copytree(root, candidate)
        (candidate / OPENAPI).write_text(content, encoding="utf-8")
        cases.append((name, candidate, expected))
    return {"cases": cases}


@when("malformed documents are checked")
def checked_encoding(encoding_context: dict[str, Any]) -> None:
    encoding_context["results"] = [
        (name, path, expected, _run(path)) for name, path, expected in encoding_context["cases"]
    ]


@then("each invalid encoding is rejected at its artifact")
def encoding_rejected(encoding_context: dict[str, Any]) -> None:
    for name, _path, expected, result in encoding_context["results"]:
        output = _output(result)
        assert result.returncode == 1, (name, output)
        assert f"{OPENAPI}: {expected}" in output, (name, expected, output)


@given("legacy or added-artifact compatibility scenarios", target_fixture="policy_context")
def policy_cases(tmp_path: Path) -> dict[str, Any]:
    baseline, candidate = _candidate(tmp_path, "frozen-additive")
    _edit(candidate, SCHEMA, lambda d: d["properties"].update(optional={"type": "string"}))
    _freeze(candidate, "frozen-v1")
    cases = [("frozen-additive", baseline, candidate, "/properties/optional", 1)]
    baseline, candidate = _candidate(tmp_path, "missing-policy")
    _edit(candidate, SCHEMA, lambda d: d["properties"].update(optional={"type": "string"}))
    _freeze(candidate, None)
    cases.append(("missing-policy", baseline, candidate, "/properties/optional", 1))
    baseline, candidate = _candidate(tmp_path, "annotation-legacy")
    _edit(candidate, SCHEMA, lambda d: d.update(title="Only annotation"))
    _freeze(candidate, "frozen-v1")
    cases.append(("annotation-legacy", baseline, candidate, None, 0))
    baseline, candidate = _candidate(tmp_path, "unknown-policy")
    _freeze(candidate, "semver-v2")
    cases.append(("unknown-policy", baseline, candidate, "/compatibility_policy", 1))
    baseline, candidate = _candidate(tmp_path, "unfrozen-add", include_readme=False)
    readme = candidate / README
    readme.parent.mkdir(parents=True, exist_ok=True)
    readme.write_text("unfrozen\n", encoding="utf-8")
    cases.append(("unfrozen-add", baseline, candidate, "artifact is not frozen", 1))
    baseline, candidate = _candidate(tmp_path, "deleted-artifact")
    (candidate / README).unlink()
    _freeze(candidate)
    cases.append(("deleted-artifact", baseline, candidate, "baseline artifact deleted", 1))
    baseline, candidate = _candidate(tmp_path, "unknown-path")
    (candidate / "openapi/other.yaml").write_text("not: [valid", encoding="utf-8")
    cases.append(("unknown-path", baseline, candidate, None, 0))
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
        output = _output(result)
        assert result.returncode == expected, (name, output)
        if needle is not None:
            assert needle in output, (name, needle, output)
