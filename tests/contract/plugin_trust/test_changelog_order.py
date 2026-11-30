from __future__ import annotations

from pathlib import Path


def test_f07_changelog_follows_u01_f06_f08() -> None:
    root = Path(__file__).resolve().parents[3]
    lines = (root / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    positions = {
        name: next(index for index, line in enumerate(lines) if marker in line)
        for name, marker in {
            "U01": "新增 U01 React 应用壳",
            "F06": "新增 ARS identity primary 安全内核",
            "F08": "增加本地持久任务内核",
            "F07": "新增插件信任注册表安全纵切",
        }.items()
    }

    assert positions["U01"] < positions["F06"] < positions["F08"] < positions["F07"]
