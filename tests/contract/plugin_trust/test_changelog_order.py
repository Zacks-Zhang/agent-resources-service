from __future__ import annotations

from pathlib import Path

import pytest

_MARKERS = {
    "U01": "新增 U01 React 应用壳",
    "F06": "新增 ARS identity primary 安全内核",
    "F08": "增加分区配额、舱壁、有界背压与脱敏可观测性",
    "F07": "新增插件信任注册表安全纵切",
}


def _assert_f07_follows_u01_f06_f08(lines: list[str]) -> None:
    positions = {
        name: next(index for index, line in enumerate(lines) if marker in line)
        for name, marker in _MARKERS.items()
    }
    assert positions["U01"] < positions["F06"] < positions["F08"] < positions["F07"]


def test_f07_changelog_follows_u01_f06_f08() -> None:
    root = Path(__file__).resolve().parents[3]
    lines = (root / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()

    _assert_f07_follows_u01_f06_f08(lines)


def test_f07_changelog_order_check_rejects_real_f08_after_f07() -> None:
    root = Path(__file__).resolve().parents[3]
    lines = (root / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    f08_index = next(index for index, line in enumerate(lines) if _MARKERS["F08"] in line)
    f08_line = lines.pop(f08_index)
    f07_index = next(index for index, line in enumerate(lines) if _MARKERS["F07"] in line)
    lines.insert(f07_index + 1, f08_line)

    with pytest.raises(AssertionError):
        _assert_f07_follows_u01_f06_f08(lines)
