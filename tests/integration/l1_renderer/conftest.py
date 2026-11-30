from __future__ import annotations

import pytest
from integration.l1_renderer.ci_adapter import install_github_actions_pid1_adapter


@pytest.fixture(autouse=True)
def github_actions_pid1_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    # Test-only seam: GitHub-hosted runners are not production PID1 reapers.
    install_github_actions_pid1_adapter(monkeypatch)
