import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "check_module_size.py"
MODULE_SIZE_LIMIT = 400


def run_size_check(directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(directory), "--max-lines", str(MODULE_SIZE_LIMIT)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def write_python_file(path: Path, line_count: int) -> None:
    path.write_text("# boundary\n" * line_count, encoding="utf-8")


def test_module_size_rejects_missing_directory(tmp_path: Path) -> None:
    result = run_size_check(tmp_path / "missing")

    assert result.returncode == 1
    assert "目录不存在或不是目录" in result.stderr


def test_module_size_rejects_empty_directory(tmp_path: Path) -> None:
    result = run_size_check(tmp_path)

    assert result.returncode == 1
    assert "目录中没有 Python 文件" in result.stderr


def test_module_size_accepts_400_lines(tmp_path: Path) -> None:
    module = tmp_path / "module.py"
    write_python_file(module, MODULE_SIZE_LIMIT)

    result = run_size_check(tmp_path)

    assert result.returncode == 0


def test_module_size_rejects_401_lines(tmp_path: Path) -> None:
    module = tmp_path / "module.py"
    write_python_file(module, MODULE_SIZE_LIMIT + 1)

    result = run_size_check(tmp_path)

    assert result.returncode == 1
    assert f"{module}: {MODULE_SIZE_LIMIT + 1}" in result.stdout
