"""Skill OpenAPI/SPI 冻结门禁的语义摘要回归。"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "check_contract_compatibility.py"
CONTRACTS = ROOT / "contracts"


def _run(*arguments: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(argument) for argument in arguments)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


def _copy_contracts(destination: Path) -> Path:
    shutil.copytree(CONTRACTS, destination)
    return destination


def test_skill_openapi_and_spi_are_frozen_and_pass_the_repository_gate() -> None:
    manifest = json.loads(
        (CONTRACTS / "common" / "compatibility-v1.json").read_text(encoding="utf-8")
    )

    result = _run()

    assert result.returncode == 0, _output(result)
    assert "openapi/skill.yaml" in manifest["artifacts"]
    assert "plugin-spi/skill/README.md" in manifest["artifacts"]
    assert f"OK {len(manifest['artifacts'])} contract artifacts" in result.stdout


def test_openapi_semantic_change_is_rejected_but_formatting_is_ignored(tmp_path: Path) -> None:
    semantic = _copy_contracts(tmp_path / "semantic")
    path = semantic / "openapi" / "skill.yaml"
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document["components"]["schemas"]["ReleaseState"]["enum"].remove("deprecated")
    path.write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True), encoding="utf-8")

    semantic_result = _run("--contracts", semantic)
    assert semantic_result.returncode == 1
    assert "openapi/skill.yaml: semantic digest differs from frozen manifest" in _output(
        semantic_result
    )

    formatting = _copy_contracts(tmp_path / "formatting")
    format_path = formatting / "openapi" / "skill.yaml"
    format_document = yaml.safe_load(format_path.read_text(encoding="utf-8"))
    format_path.write_text(
        yaml.safe_dump(format_document, sort_keys=True, allow_unicode=True, width=60),
        encoding="utf-8",
    )

    formatting_result = _run("--contracts", formatting)
    assert formatting_result.returncode == 0, _output(formatting_result)


def test_spi_normative_change_is_rejected_but_whitespace_is_ignored(tmp_path: Path) -> None:
    semantic = _copy_contracts(tmp_path / "semantic")
    path = semantic / "plugin-spi" / "skill" / "README.md"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("不得自行执行", "可以自行执行", 1), encoding="utf-8")

    semantic_result = _run("--contracts", semantic)
    assert semantic_result.returncode == 1
    assert "plugin-spi/skill/README.md: semantic digest differs from frozen manifest" in _output(
        semantic_result
    )

    formatting = _copy_contracts(tmp_path / "formatting")
    format_path = formatting / "plugin-spi" / "skill" / "README.md"
    original = format_path.read_text(encoding="utf-8")
    formatted = "\n".join(line + "   " for line in original.splitlines()) + "\n"
    format_path.write_text(formatted.replace("\n", "\r\n"), encoding="utf-8")

    formatting_result = _run("--contracts", formatting)
    assert formatting_result.returncode == 0, _output(formatting_result)


def test_baseline_reports_the_openapi_pointer_that_changed(tmp_path: Path) -> None:
    baseline = _copy_contracts(tmp_path / "baseline")
    candidate = _copy_contracts(tmp_path / "candidate")
    path = candidate / "openapi" / "skill.yaml"
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document["paths"].pop("/api/v1/callers/{caller_id}/skills:resolve")
    path.write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True), encoding="utf-8")

    result = _run("--contracts", candidate, "--baseline", baseline)

    assert result.returncode == 1
    assert "openapi/skill.yaml: /paths/" in _output(result)
