from __future__ import annotations

import hashlib
import json
import runpy
import shutil
import socket
import subprocess
import sys
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from pytest_bdd import given, parsers, then, when

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/generate_mcp_types.py"
CONTRACTS = ROOT / "contracts/mcp/2026-07-28"
GENERATED = ROOT / "src/ars/domains/mcp/protocol/generated"
semantic_diff = runpy.run_path(str(SCRIPT))["semantic_diff"]
EXPECTED_ARTIFACT_COUNT = 5
SHA256_HEX_LENGTH = 64


@dataclass
class DriftState:
    version: str
    contract_root: Path = CONTRACTS
    manifest: dict[str, Any] = field(default_factory=dict)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    digest_errors: list[str] = field(default_factory=list)
    crosscheck: dict[str, bool] = field(default_factory=dict)
    generated_modules: list[Path] = field(default_factory=list)
    provenance_errors: list[str] = field(default_factory=list)
    temporary_repo: Path | None = None
    regeneration_result: subprocess.CompletedProcess[str] | None = None
    check_result: subprocess.CompletedProcess[str] | None = None
    before: dict[str, bytes] = field(default_factory=dict)
    after: dict[str, bytes] = field(default_factory=dict)
    changed_module: str | None = None
    baseline: Any = None
    candidate: Any = None
    differences: list[str] = field(default_factory=list)
    semantic_exit: int | None = None


@pytest.fixture
def drift_state() -> DriftState:
    return DriftState(version="2026-07-28")


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*.py")
        if "__pycache__" not in path.parts
    }


def _copy_repository(state: DriftState, destination: Path) -> None:
    state.temporary_repo = destination
    (destination / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, destination / "scripts/generate_mcp_types.py")
    shutil.copytree(CONTRACTS, destination / "contracts/mcp/2026-07-28")
    generated = destination / "src/ars/domains/mcp/protocol/generated"
    shutil.copytree(GENERATED, generated)
    state.before = _snapshot(generated)


def _run_generator(state: DriftState, *arguments: str) -> subprocess.CompletedProcess[str]:
    assert state.temporary_repo is not None
    script = state.temporary_repo / "scripts/generate_mcp_types.py"
    return subprocess.run(
        [sys.executable, str(script), *arguments],
        cwd=state.temporary_repo,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _temporary_generated(state: DriftState) -> Path:
    assert state.temporary_repo is not None
    return state.temporary_repo / "src/ars/domains/mcp/protocol/generated"


def _load_schema() -> dict[str, Any]:
    return json.loads((CONTRACTS / "core/schema.json").read_text(encoding="utf-8"))


@given(parsers.parse('the frozen MCP protocol version is "{version}"'))
def frozen_version(drift_state: DriftState, version: str) -> None:
    assert drift_state.version == version == "2026-07-28"


@given(parsers.parse('the frozen contract directory "{path}"'))
def frozen_contract_directory(drift_state: DriftState, path: str) -> None:
    drift_state.contract_root = ROOT / path
    assert drift_state.contract_root == CONTRACTS


@when("the source manifest is validated with network access disabled")
def validate_sources(drift_state: DriftState, monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(*args: object, **kwargs: object) -> None:
        raise AssertionError("source validation attempted network access")

    monkeypatch.setattr(socket, "create_connection", denied)
    root = drift_state.contract_root
    drift_state.manifest = json.loads((root / "sources.json").read_text(encoding="utf-8"))
    for family in ("core", "tasks"):
        drift_state.artifacts.extend(drift_state.manifest[family]["files"])
    drift_state.artifacts.append(drift_state.manifest["tasks"]["specification"])
    for artifact in drift_state.artifacts:
        relative = artifact.get("path")
        if relative is None:
            continue
        digest = hashlib.sha256((root / relative).read_bytes()).hexdigest()
        if digest != artifact["sha256"]:
            drift_state.digest_errors.append(relative)


@then("the official core JSON Schema, core schema.ts, and Tasks extension schema are present")
def official_artifacts_present(drift_state: DriftState) -> None:
    for relative in ("core/schema.json", "core/schema.ts", "tasks/schema.json", "tasks/schema.ts"):
        assert (drift_state.contract_root / relative).is_file()


@then("every artifact records an official source URL and release digest")
def artifact_sources_complete(drift_state: DriftState) -> None:
    assert len(drift_state.artifacts) == EXPECTED_ARTIFACT_COUNT
    for artifact in drift_state.artifacts:
        assert artifact["rawUrl"].startswith("https://raw.githubusercontent.com/")
        assert len(artifact["sha256"]) == SHA256_HEX_LENGTH


@then("every frozen artifact matches its recorded digest")
def artifact_digests_match(drift_state: DriftState) -> None:
    assert drift_state.digest_errors == []


@then("no retrieval URL uses a mutable latest alias")
def no_latest_source(drift_state: DriftState) -> None:
    assert all("latest" not in artifact["rawUrl"] for artifact in drift_state.artifacts)


@given("the frozen core JSON Schema and schema.ts come from the same release")
def core_sources_same_release(drift_state: DriftState) -> None:
    manifest = json.loads((CONTRACTS / "sources.json").read_text(encoding="utf-8"))
    files = {entry["path"]: entry for entry in manifest["core"]["files"]}
    commit = manifest["core"]["commit"]
    assert manifest["core"]["officialTag"] == "2026-07-28"
    assert all(commit in files[path]["rawUrl"] for path in ("core/schema.json", "core/schema.ts"))


@when("the generator inputs and TypeScript cross-check are inspected")
def inspect_generation_and_typescript(drift_state: DriftState) -> None:
    schema = _load_schema()
    typescript = (CONTRACTS / "core/schema.ts").read_text(encoding="utf-8")
    drift_state.crosscheck = {
        "types": all(
            marker in typescript
            for marker in (
                "export interface Tool",
                "export interface DiscoverRequest",
                "export interface Result",
                "export type ContentBlock",
            )
        ),
        "constants": all(
            marker in typescript
            for marker in (
                'method: "server/discover"',
                "HEADER_MISMATCH = -32020",
                "UNSUPPORTED_PROTOCOL_VERSION = -32022",
                "MISSING_REQUIRED_CLIENT_CAPABILITY = -32021",
            )
        ),
        "comments": all(
            marker in typescript
            for marker in (
                "Servers MUST NOT infer capabilities from prior requests",
                "Servers implementing this protocol version MUST include this field",
                "this value MUST match the `MCP-Protocol-Version`",
            )
        ),
        "definitions": {"Tool", "DiscoverRequest", "Result", "ContentBlock"}
        <= schema["$defs"].keys(),
    }


@then("only the frozen JSON Schema and Tasks schema drive Pydantic generation")
def generator_uses_json_schemas() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    load_source = source.split("def _load_source", 1)[1].split("def _generate", 1)[0]
    assert 'for source in ("core", "tasks")' in source
    assert '(contract_root / source / "schema.json").read_bytes()' in load_source
    assert "schema.ts" not in load_source


@then("the schema.ts cross-check covers core types, wire constants, and normative comments")
def typescript_crosscheck_complete(drift_state: DriftState) -> None:
    assert drift_state.crosscheck == {
        "types": True,
        "constants": True,
        "comments": True,
        "definitions": True,
    }


@given("the checked-in generated Pydantic v2 modules")
def checked_in_generated_modules(drift_state: DriftState) -> None:
    drift_state.generated_modules = [
        path
        for path in GENERATED.rglob("*.py")
        if path.relative_to(GENERATED).parts[0] in {"core", "tasks"}
    ]
    assert drift_state.generated_modules


@when("their provenance headers are compared with the source manifest")
def compare_provenance(drift_state: DriftState) -> None:
    manifest = json.loads((CONTRACTS / "sources.json").read_text(encoding="utf-8"))
    digests = {
        family: next(
            entry["sha256"]
            for entry in manifest[family]["files"]
            if entry["path"].endswith("schema.json")
        )
        for family in ("core", "tasks")
    }
    for path in drift_state.generated_modules:
        family = path.relative_to(GENERATED).parts[0]
        header = "\n".join(path.read_text(encoding="utf-8").splitlines()[:3])
        if "DO NOT EDIT" not in header:
            drift_state.provenance_errors.append(f"{path}: marker")
        if f"# Source-SHA256: sha256:{digests[family]}" not in header:
            drift_state.provenance_errors.append(f"{path}: digest")


@then("every generated module has a generated-file do-not-edit marker")
def generated_markers_present(drift_state: DriftState) -> None:
    assert not any(error.endswith("marker") for error in drift_state.provenance_errors)


@then("every generated module records the digest of its frozen source")
def generated_digests_present(drift_state: DriftState) -> None:
    assert drift_state.provenance_errors == []


@given("a clean checkout with no uncommitted generated files")
def clean_repository_copy(drift_state: DriftState, tmp_path: Path) -> None:
    _copy_repository(drift_state, tmp_path / "repository")
    generated = _temporary_generated(drift_state)
    assert drift_state.before == _snapshot(generated)


@when("the MCP types are regenerated from the frozen schemas")
def regenerate_types(drift_state: DriftState) -> None:
    drift_state.regeneration_result = _run_generator(drift_state)
    drift_state.after = _snapshot(_temporary_generated(drift_state))


@when(parsers.parse('the command "uv run python scripts/generate_mcp_types.py --check" runs'))
def run_check_mode(drift_state: DriftState) -> None:
    drift_state.check_result = _run_generator(drift_state, "--check")


@then("regeneration exits with code 0")
def regeneration_succeeds(drift_state: DriftState) -> None:
    result = drift_state.regeneration_result
    assert result is not None
    assert result.returncode == 0, result.stderr


@then("check mode exits with code 0")
def check_succeeds(drift_state: DriftState) -> None:
    result = drift_state.check_result
    assert result is not None
    assert result.returncode == 0, result.stderr


@then("regenerated files are byte-for-byte identical to the checked-in files")
def regenerated_bytes_match(drift_state: DriftState) -> None:
    assert drift_state.after == drift_state.before


@then("the generated file diff is empty")
def regenerated_diff_empty(drift_state: DriftState) -> None:
    assert drift_state.before.keys() == drift_state.after.keys()
    assert not [
        name for name in drift_state.before if drift_state.before[name] != drift_state.after[name]
    ]


@given("a generated MCP module differs from its reproducible output")
def manually_edit_generated_module(drift_state: DriftState, tmp_path: Path) -> None:
    _copy_repository(drift_state, tmp_path / "repository")
    generated = _temporary_generated(drift_state)
    changed = generated / "core/_001.py"
    changed.write_text(changed.read_text(encoding="utf-8") + "# manual drift\n", encoding="utf-8")
    drift_state.changed_module = "generated/core/_001.py"


@then("check mode exits with a non-zero code")
def check_rejects_drift(drift_state: DriftState) -> None:
    assert drift_state.check_result is not None
    assert drift_state.check_result.returncode != 0


@then("the drift report names the manually changed module")
def drift_names_module(drift_state: DriftState) -> None:
    assert drift_state.check_result is not None
    assert drift_state.changed_module is not None
    output = drift_state.check_result.stdout + drift_state.check_result.stderr
    assert drift_state.changed_module in output


@given("an exact copy of the frozen core JSON Schema")
def identical_schema(drift_state: DriftState) -> None:
    drift_state.baseline = _load_schema()
    drift_state.candidate = deepcopy(drift_state.baseline)


@given("a copy of the frozen core JSON Schema")
def copied_schema(drift_state: DriftState) -> None:
    identical_schema(drift_state)


@when("the semantic diff compares it with the frozen baseline")
def compare_schema_semantics(drift_state: DriftState) -> None:
    drift_state.differences = semantic_diff(drift_state.baseline, drift_state.candidate)
    drift_state.semantic_exit = int(bool(drift_state.differences))


@when(parsers.parse('the semantic mutation "{mutation}" is applied'))
def mutate_schema(drift_state: DriftState, mutation: str) -> None:
    definitions = drift_state.candidate["$defs"]
    if mutation == "remove name from Tool required":
        definitions["Tool"]["required"].remove("name")
    elif mutation == "remove one alternative from ContentBlock":
        definitions["ContentBlock"]["anyOf"].pop()
    elif mutation == "remove user from Role enum":
        definitions["Role"]["enum"].remove("user")
    elif mutation == "change Tool additionalProperties":
        current = definitions["Tool"].get("additionalProperties", True)
        definitions["Tool"]["additionalProperties"] = not current
    else:
        raise AssertionError(f"unknown mutation: {mutation}")


@then("the semantic diff exits with code 0")
def semantic_diff_succeeds(drift_state: DriftState) -> None:
    assert drift_state.semantic_exit == 0


@then("no required, union, enum, or additionalProperties drift is reported")
def no_semantic_drift(drift_state: DriftState) -> None:
    assert drift_state.differences == []


@then("the semantic diff exits with a non-zero code")
def semantic_diff_rejects(drift_state: DriftState) -> None:
    assert drift_state.semantic_exit != 0


@then(parsers.parse('the drift report identifies "{kind}" and "{location}"'))
def semantic_drift_location(drift_state: DriftState, kind: str, location: str) -> None:
    report = "\n".join(drift_state.differences)
    assert kind in report
    assert location in report
