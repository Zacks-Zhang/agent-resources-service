import os
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parents[2]


def test_import_linter_rejects_api_dependency_on_main(tmp_path: Path) -> None:
    shutil.copytree(PROJECT_ROOT / "src", tmp_path / "src")
    shutil.copy2(PROJECT_ROOT / "pyproject.toml", tmp_path / "pyproject.toml")
    health_module = tmp_path / "src" / "ars" / "api" / "health.py"
    health_module.write_text(
        "from ars.main import app\n" + health_module.read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    executable = Path(sys.executable).with_name("lint-imports")
    result = subprocess.run(
        [str(executable), "--config", str(tmp_path / "pyproject.toml")],
        cwd=tmp_path,
        env=os.environ | {"PYTHONPATH": str(tmp_path / "src")},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert "Contracts: 0 kept, 1 broken" in output
