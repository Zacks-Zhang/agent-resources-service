import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = PROJECT_ROOT / "scripts/check_contract_compatibility.py"
CONTRACTS = PROJECT_ROOT / "contracts"
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def _run(*arguments: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(argument) for argument in arguments)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _copy_contracts(destination: Path) -> Path:
    shutil.copytree(CONTRACTS, destination)
    return destination


def _mutate_real_contract(contracts: Path, experiment: str) -> str:
    if experiment == "golden_digest":
        relative = "identity/golden/digests.json"
        path = contracts / relative
        document = _read_json(path)
        document["actor_context"]["digest"] = "sha256:" + "0" * 64
    elif experiment == "cursor_expected_token":
        relative = "common/golden/cursor.json"
        path = contracts / relative
        document = _read_json(path)
        document["token"] = "broken-token"
    else:
        relative = "common/problem-details.schema.json"
        if experiment == "cursor_sort_version":
            relative = "common/list-cursor.schema.json"
        path = contracts / relative
        document = _read_json(path)
        if experiment == "missing_problem_field":
            del document["properties"]["code"]
        elif experiment == "problem_field_type":
            document["properties"]["status"]["type"] = "string"
        elif experiment == "cursor_sort_version":
            document["properties"]["sort_version"]["pattern"] = "^changed$"
    _write_json(path, document)
    return relative


def test_default_accepts_repository_contracts() -> None:
    manifest = _read_json(CONTRACTS / "common/compatibility-v1.json")
    result = _run()

    assert result.returncode == 0, _output(result)
    assert f"OK {len(manifest['artifacts'])} contract artifacts" in result.stdout


def test_real_contract_negative_experiments(tmp_path: Path) -> None:
    experiments = (
        "missing_problem_field",
        "problem_field_type",
        "golden_digest",
        "cursor_sort_version",
        "cursor_expected_token",
    )
    for experiment in experiments:
        contracts = _copy_contracts(tmp_path / experiment / "contracts")
        relative = _mutate_real_contract(contracts, experiment)

        result = _run("--contracts", contracts)
        output = _output(result)

        assert result.returncode == 1, (experiment, output)
        assert f"{relative}: semantic digest differs from frozen manifest" in output, (
            experiment,
            output,
        )


def test_baseline_reports_all_schema_json_pointer_differences(tmp_path: Path) -> None:
    baseline = _copy_contracts(tmp_path / "baseline")
    candidate = _copy_contracts(tmp_path / "candidate")
    path = candidate / "common/problem-details.schema.json"
    document = _read_json(path)
    del document["properties"]["code"]
    document["required"].remove("request_id")
    document["properties"]["status"]["type"] = "string"
    document["properties"]["request_id"]["pattern"] = "^changed$"
    document["allOf"][0]["if"]["properties"]["retryable"]["const"] = True
    _write_json(path, document)

    result = _run("--contracts", candidate, "--baseline", baseline)
    output = _output(result)

    assert result.returncode == 1, output
    for pointer in (
        "/properties/code",
        "/required/4",
        "/properties/status/type",
        "/properties/request_id/pattern",
        "/allOf/0/if/properties/retryable/const",
    ):
        assert f"common/problem-details.schema.json: {pointer}" in output, output


def test_baseline_reports_golden_json_pointer(tmp_path: Path) -> None:
    baseline = _copy_contracts(tmp_path / "baseline")
    candidate = _copy_contracts(tmp_path / "candidate")
    path = candidate / "identity/golden/digests.json"
    document = _read_json(path)
    document["actor_context"]["digest"] = "sha256:" + "0" * 64
    _write_json(path, document)

    result = _run("--contracts", candidate, "--baseline", baseline)
    output = _output(result)

    assert result.returncode == 1, output
    assert "identity/golden/digests.json: /actor_context/digest" in output


def test_added_and_deleted_artifacts_require_review(tmp_path: Path) -> None:
    added = _copy_contracts(tmp_path / "added")
    added_path = added / "common/review-required.schema.json"
    _write_json(added_path, {"$schema": SCHEMA_DIALECT, "type": "object"})
    deleted = _copy_contracts(tmp_path / "deleted")
    (deleted / "common/problem-details.schema.json").unlink()

    added_result = _run("--contracts", added)
    deleted_result = _run("--contracts", deleted)

    assert added_result.returncode == 1
    assert "common/review-required.schema.json: artifact is not frozen" in _output(added_result)
    assert deleted_result.returncode == 1
    assert "common/problem-details.schema.json: frozen artifact is missing" in _output(
        deleted_result
    )


def test_rejects_empty_schema_and_duplicate_keys(tmp_path: Path) -> None:
    empty = _copy_contracts(tmp_path / "empty")
    _write_json(
        empty / "common/problem-details.schema.json",
        {
            "$schema": SCHEMA_DIALECT,
            "title": "No root validation",
            "$defs": {"Local": {"type": "string"}},
        },
    )
    duplicate = _copy_contracts(tmp_path / "duplicate")
    (duplicate / "common/problem-details.schema.json").write_text(
        f'{{"$schema":"{SCHEMA_DIALECT}","type":"object","type":"string"}}',
        encoding="utf-8",
    )

    empty_result = _run("--contracts", empty)
    duplicate_result = _run("--contracts", duplicate)

    assert empty_result.returncode == 1
    assert "common/problem-details.schema.json: /: no root validation keyword" in _output(
        empty_result
    )
    assert duplicate_result.returncode == 1
    assert "common/problem-details.schema.json: duplicate object key 'type'" in _output(
        duplicate_result
    )


def test_rejects_external_schema_reference(tmp_path: Path) -> None:
    candidate = _copy_contracts(tmp_path / "contracts")
    path = candidate / "common/problem-details.schema.json"
    document = _read_json(path)
    document["properties"]["extensions"] = {"$ref": "https://example.com/external.json"}
    _write_json(path, document)

    result = _run("--contracts", candidate)

    assert result.returncode == 1
    assert "common/problem-details.schema.json" in _output(result)
    assert "only local JSON Pointer $ref" in _output(result)


def test_schema_definition_errors_precede_manifest_checks(tmp_path: Path) -> None:
    cases = {
        "missing_ref": (
            {"$schema": SCHEMA_DIALECT, "$defs": {}, "$ref": "#/$defs/missing"},
            ("#/$defs/missing",),
        ),
        "conditional_missing_ref": (
            {
                "$schema": SCHEMA_DIALECT,
                "type": "object",
                "if": {"$ref": "#/$defs/missing"},
            },
            ("if", "#/$defs/missing"),
        ),
        "ref_cycle": (
            {
                "$schema": SCHEMA_DIALECT,
                "$defs": {"Loop": {"type": "object", "$ref": "#/$defs/Loop"}},
                "$ref": "#/$defs/Loop",
            },
            ("cyclic $ref without instance progress",),
        ),
        "not": (
            {"$schema": SCHEMA_DIALECT, "type": "object", "not": True},
            ("not", "unsupported schema keywords"),
        ),
        "contains": (
            {"$schema": SCHEMA_DIALECT, "type": "array", "contains": {"type": "string"}},
            ("contains",),
        ),
        "max_properties": (
            {"$schema": SCHEMA_DIALECT, "type": "object", "maxProperties": 2},
            ("maxProperties",),
        ),
    }
    for name, (schema, expected_fragments) in cases.items():
        contracts = tmp_path / name / "contracts"
        (contracts / "common").mkdir(parents=True)
        _write_json(contracts / "common/invalid.schema.json", schema)
        _write_json(
            contracts / "common/compatibility-v1.json",
            {"format_version": 1, "artifacts": {}},
        )

        result = _run("--contracts", contracts)
        output = _output(result)

        assert result.returncode == 1, (name, output)
        assert "common/invalid.schema.json" in output, (name, output)
        for fragment in expected_fragments:
            assert fragment in output, (name, output)
        assert "semantic digest differs" not in output, (name, output)
        assert "frozen artifact is missing" not in output, (name, output)


def test_annotation_only_changes_are_compatible(tmp_path: Path) -> None:
    candidate = _copy_contracts(tmp_path / "contracts")
    path = candidate / "common/problem-details.schema.json"
    document = _read_json(path)
    document["title"] = "Changed title"
    document["description"] = "New documentation"
    document["$comment"] = "Review note"
    document["properties"]["status"]["examples"] = [200, 503]
    document["properties"]["status"]["description"] = "HTTP status"
    _write_json(path, document)

    result = _run("--contracts", candidate, "--baseline", CONTRACTS)

    assert result.returncode == 0, _output(result)


def test_invalid_manifest_and_missing_directory_are_clear(tmp_path: Path) -> None:
    candidate = _copy_contracts(tmp_path / "contracts")
    manifest_path = candidate / "common/compatibility-v1.json"
    manifest = _read_json(manifest_path)
    manifest["format_version"] = True
    _write_json(manifest_path, manifest)

    manifest_result = _run("--contracts", candidate)
    missing_result = _run("--contracts", tmp_path / "missing")

    assert manifest_result.returncode == 1
    assert "/format_version must be 1" in _output(manifest_result)
    assert missing_result.returncode == 1
    assert "contracts directory does not exist" in _output(missing_result)
