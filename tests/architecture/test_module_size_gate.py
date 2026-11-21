import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "check_module_size.py"


def run_size_check(directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(directory), "--max-lines", "400"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_module_size_rejects_missing_directory(tmp_path: Path) -> None:
    result = run_size_check(tmp_path / "missing")

    assert result.returncode == 1
    assert "目录不存在或不是目录" in result.stderr


def test_module_size_rejects_empty_directory(tmp_path: Path) -> None:
    result = run_size_check(tmp_path)

    assert result.returncode == 1
    assert "目录中没有 Python 文件" in result.stderr
