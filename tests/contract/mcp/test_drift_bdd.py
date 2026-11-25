import hashlib
import importlib
import json

from pytest_bdd import scenarios

pytest_plugins = ["drift_bdd_steps"]

scenarios("../../../features/mcp/schema_drift.feature")


def test_check_rejects_synchronized_outputs_when_source_pin_is_stale(drift_state, tmp_path) -> None:
    helpers = importlib.import_module("drift_bdd_steps")
    helpers._copy_repository(drift_state, tmp_path / "repository")
    schema_path = drift_state.temporary_repo / "contracts/mcp/2026-07-28/core/schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    schema["$defs"]["Tool"]["required"].remove("name")
    schema_path.write_text(
        json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    sources_path = drift_state.temporary_repo / "contracts/mcp/2026-07-28/sources.json"
    original_sources = sources_path.read_bytes()
    generator_path = drift_state.temporary_repo / "scripts/generate_mcp_types.py"
    original_generator = generator_path.read_bytes()
    sources = json.loads(original_sources)
    core_schema = next(
        entry for entry in sources["core"]["files"] if entry["path"] == "core/schema.json"
    )
    core_schema["sha256"] = hashlib.sha256(schema_path.read_bytes()).hexdigest()
    sources_path.write_text(
        json.dumps(sources, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    old_digest = next(
        entry["sha256"]
        for entry in json.loads(original_sources)["core"]["files"]
        if entry["path"] == "core/schema.json"
    )
    generator_path.write_text(
        original_generator.decode("utf-8").replace(old_digest, core_schema["sha256"]),
        encoding="utf-8",
    )

    regenerated = helpers._run_generator(drift_state)
    assert regenerated.returncode == 0, regenerated.stdout + regenerated.stderr
    generator_path.write_bytes(original_generator)
    sources_path.write_bytes(original_sources)
    checked = helpers._run_generator(drift_state, "--check")

    output = checked.stdout + checked.stderr
    assert checked.returncode != 0
    assert "core/schema.json" in output
    assert "sources" in output or "digest" in output
