from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = ROOT / "contracts/mcp"
NOTICE_PATH = CONTRACTS / "THIRD_PARTY_NOTICES.md"
CORE_LICENSE_PATH = CONTRACTS / "2026-07-28/core/LICENSE"
TASKS_LICENSE_PATH = CONTRACTS / "2026-07-28/tasks/LICENSE"
ROOT_LICENSE_PATH = ROOT / "LICENSE"

CORE_LICENSE_SHA256 = "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a"
TASKS_LICENSE_SHA256 = "70559d215777f20bb14de53b336db2bb41fc58712f1d6f43e6a7dd2c82b1d6df"
ROOT_LICENSE_SHA256 = "17a4748a7858753d8b24fd07e7984226e19d1c1fafb90c99dfa83cb5603c50ac"


def test_vendored_licenses_match_pinned_upstream_bytes() -> None:
    assert _sha256(CORE_LICENSE_PATH) == CORE_LICENSE_SHA256
    assert _sha256(TASKS_LICENSE_PATH) == TASKS_LICENSE_SHA256

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    assert "2026-07-28/core/LICENSE" in notice
    assert CORE_LICENSE_SHA256 in notice
    assert "2026-07-28/tasks/LICENSE" in notice
    assert TASKS_LICENSE_SHA256 in notice


def test_notice_records_sources_scope_and_license_boundaries() -> None:
    notice = NOTICE_PATH.read_text(encoding="utf-8")

    for expected in (
        "modelcontextprotocol/modelcontextprotocol",
        "2026-07-28",
        "5f5440bb26a62e2cf3440b92da5a667efa03b267",
        "modelcontextprotocol/ext-tasks",
        "v0.2.3",
        "cc9aaac1047a9440b07486e38f37060bbebeef4c",
        "2026-07-28/core/schema.json",
        "2026-07-28/core/schema.ts",
        "2026-07-28/tasks/schema.json",
        "2026-07-28/tasks/schema.ts",
        "2026-07-28/tasks/specification.md",
        "src/ars/domains/mcp/protocol/generated/",
        "从 MIT License 向 Apache License 2.0",
        "CC-BY-4.0",
        "不同的许可历史",
        "仓库根 MIT License 仅适用于",
        "不会重新许可",
    ):
        assert expected in notice


def test_documentation_links_to_notice_and_preserves_root_license_scope() -> None:
    contracts_readme = (CONTRACTS / "README.md").read_text(encoding="utf-8")
    protocol_readme_path = ROOT / "docs/protocols/mcp/README.md"
    protocol_readme = protocol_readme_path.read_text(encoding="utf-8")
    root_readme = (ROOT / "README.md").read_text(encoding="utf-8")

    contracts_notice = CONTRACTS / "THIRD_PARTY_NOTICES.md"
    protocol_notice = protocol_readme_path.parent / "../../../contracts/mcp/THIRD_PARTY_NOTICES.md"
    root_notice = ROOT / "contracts/mcp/THIRD_PARTY_NOTICES.md"

    assert "[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)" in contracts_readme
    assert contracts_notice.is_file()
    assert "仓库根的 MIT" in protocol_readme
    assert "不会覆盖" in protocol_readme
    assert "../../../contracts/mcp/THIRD_PARTY_NOTICES.md" in protocol_readme
    assert protocol_notice.resolve() == contracts_notice.resolve()
    assert protocol_readme_path.is_file()
    assert "## 协议资产与第三方许可" in root_readme
    assert "contracts/mcp/THIRD_PARTY_NOTICES.md" in root_readme
    assert root_notice.is_file()
    assert "本项目代码" in root_readme
    assert _sha256(ROOT_LICENSE_PATH) == ROOT_LICENSE_SHA256


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
