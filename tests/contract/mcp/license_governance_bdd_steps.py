from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, then, when

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = ROOT / "contracts/mcp"
CORE_LICENSE = CONTRACTS / "2026-07-28/core/LICENSE"
TASKS_LICENSE = CONTRACTS / "2026-07-28/tasks/LICENSE"
NOTICE = CONTRACTS / "THIRD_PARTY_NOTICES.md"
CORE_LICENSE_SHA256 = "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a"
TASKS_LICENSE_SHA256 = "70559d215777f20bb14de53b336db2bb41fc58712f1d6f43e6a7dd2c82b1d6df"


@dataclass
class LicenseGovernanceState:
    expected_core_commit: str | None = None
    expected_tasks_commit: str | None = None
    digests: dict[str, str] = field(default_factory=dict)
    notice: str = ""
    root_license: str = ""
    contracts_readme: str = ""
    protocol_readme: str = ""
    root_readme: str = ""


@pytest.fixture
def license_governance_state() -> LicenseGovernanceState:
    return LicenseGovernanceState()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@given(parsers.parse('the MCP protocol assets are frozen at commit "{commit}"'))
def core_assets_are_frozen(license_governance_state: LicenseGovernanceState, commit: str) -> None:
    license_governance_state.expected_core_commit = commit
    sources = json.loads((CONTRACTS / "2026-07-28/sources.json").read_text(encoding="utf-8"))
    assert sources["core"]["commit"] == commit
    assert sources["core"]["officialTag"] == "2026-07-28"


@given(parsers.parse('the Tasks extension is frozen at commit "{commit}"'))
def tasks_assets_are_frozen(license_governance_state: LicenseGovernanceState, commit: str) -> None:
    license_governance_state.expected_tasks_commit = commit
    sources = json.loads((CONTRACTS / "2026-07-28/sources.json").read_text(encoding="utf-8"))
    assert sources["tasks"]["commit"] == commit
    assert sources["tasks"]["officialTag"] == "v0.2.3"


@when("the vendored license copies are checked")
def check_vendored_license_copies(license_governance_state: LicenseGovernanceState) -> None:
    assert CORE_LICENSE.is_file()
    assert TASKS_LICENSE.is_file()
    assert NOTICE.is_file()
    license_governance_state.digests = {
        "core": _sha256(CORE_LICENSE),
        "tasks": _sha256(TASKS_LICENSE),
    }
    license_governance_state.notice = NOTICE.read_text(encoding="utf-8")


@then("both copies match their pinned SHA256 digests byte for byte")
def license_digests_match(license_governance_state: LicenseGovernanceState) -> None:
    assert license_governance_state.digests == {
        "core": CORE_LICENSE_SHA256,
        "tasks": TASKS_LICENSE_SHA256,
    }


@then("the third-party notice records each source path and digest")
def notice_records_paths_and_digests(license_governance_state: LicenseGovernanceState) -> None:
    state = license_governance_state
    assert state.expected_core_commit == "5f5440bb26a62e2cf3440b92da5a667efa03b267"
    assert state.expected_tasks_commit == "cc9aaac1047a9440b07486e38f37060bbebeef4c"
    for expected in (
        "2026-07-28/core/LICENSE",
        CORE_LICENSE_SHA256,
        "2026-07-28/tasks/LICENSE",
        TASKS_LICENSE_SHA256,
        "5f5440bb26a62e2cf3440b92da5a667efa03b267",
        "cc9aaac1047a9440b07486e38f37060bbebeef4c",
    ):
        assert expected in state.notice


@given("the repository root is licensed under MIT")
def repository_root_is_mit(license_governance_state: LicenseGovernanceState) -> None:
    root_license_path = ROOT / "LICENSE"
    assert root_license_path.is_file()
    license_governance_state.root_license = root_license_path.read_text(encoding="utf-8")
    assert license_governance_state.root_license.startswith("MIT License\n")


@when("the protocol and repository documentation describe vendored assets")
def read_asset_scope_documentation(
    license_governance_state: LicenseGovernanceState,
) -> None:
    state = license_governance_state
    state.notice = NOTICE.read_text(encoding="utf-8")
    state.contracts_readme = (CONTRACTS / "README.md").read_text(encoding="utf-8")
    state.protocol_readme = (ROOT / "docs/protocols/mcp/README.md").read_text(encoding="utf-8")
    state.root_readme = (ROOT / "README.md").read_text(encoding="utf-8")


@then("the root license does not override upstream terms")
def root_license_does_not_override_upstream(
    license_governance_state: LicenseGovernanceState,
) -> None:
    state = license_governance_state
    assert "仓库根 MIT License 仅适用于" in state.notice
    assert "不覆盖或取代 vendored 协议资产" in state.contracts_readme
    assert "仓库根的 MIT" in state.protocol_readme
    assert "不会覆盖" in state.protocol_readme
    assert "不覆盖、取代或重新许可这些 vendored 资产" in state.root_readme


@then("the documentation directs readers to the third-party notice")
def documentation_links_notice(license_governance_state: LicenseGovernanceState) -> None:
    state = license_governance_state
    assert "[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)" in state.contracts_readme
    protocol_link = ROOT / "docs/protocols/mcp/../../../contracts/mcp/THIRD_PARTY_NOTICES.md"
    assert "../../../contracts/mcp/THIRD_PARTY_NOTICES.md" in state.protocol_readme
    assert protocol_link.resolve() == NOTICE.resolve()
    assert "[MCP 第三方许可声明](contracts/mcp/THIRD_PARTY_NOTICES.md)" in state.root_readme


@then("the notice does not claim to relicense upstream or project code")
def notice_does_not_relicense(license_governance_state: LicenseGovernanceState) -> None:
    notice = license_governance_state.notice
    assert "不会重新许可" in notice
    assert "不把本项目根 MIT License 扩展到这些上游资产" in notice
    assert "不构成额外的重新许可" in notice
