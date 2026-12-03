from __future__ import annotations

import os
import sys
from dataclasses import replace
from typing import Any

import pytest
from integration.l1_renderer import ci_adapter
from integration.l1_renderer.ci_adapter import _SYNTHETIC_PID1, install_github_actions_pid1_adapter

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    process_group,
    supervisor,
)
from ars.plugin_runtime.l1.renderer.reaper import Pid1ReaperCapability


@pytest.mark.asyncio
async def test_ci_adapter_runs_default_worker_only_for_missing_reaper_on_github(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")

    installed = install_github_actions_pid1_adapter(monkeypatch, actual_ready=False)

    assert installed
    renderer = L1Renderer()
    async with renderer:
        assert await renderer.parse_yaml("value: ci-adapter\n") == {"value": "ci-adapter"}

    custom = ("custom-python", "-c", "pass")
    explicit = L1Renderer(_worker_command=custom)
    assert explicit._worker_command == custom
    await explicit.close()


@pytest.mark.asyncio
async def test_ci_adapter_is_inert_off_github_and_production_gate_stays_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "false")
    unavailable = Pid1ReaperCapability(True, False, "python3", None)
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: unavailable)
    spawn_calls = 0

    async def unexpected_spawn(*args: object, **kwargs: object) -> Any:
        nonlocal spawn_calls
        del args, kwargs
        spawn_calls += 1
        raise AssertionError("production gate must block spawn")

    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", unexpected_spawn)
    assert not install_github_actions_pid1_adapter(monkeypatch, actual_ready=False)
    renderer = L1Renderer()
    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: must-not-run\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert spawn_calls == 0


@pytest.mark.asyncio
async def test_ci_adapter_keeps_production_reaper_identity_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert install_github_actions_pid1_adapter(monkeypatch, actual_ready=False)
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    renderer = L1Renderer()
    await renderer.__aenter__()
    changed = replace(_SYNTHETIC_PID1, device=1)
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: changed)
    spawn_calls = 0

    async def unexpected_spawn(*args: object, **kwargs: object) -> Any:
        nonlocal spawn_calls
        del args, kwargs
        spawn_calls += 1
        raise AssertionError("changed PID1 identity must block spawn")

    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", unexpected_spawn)
    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: must-not-run\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert spawn_calls == 0


@pytest.mark.asyncio
async def test_ci_adapter_runs_when_hosted_pid1_ready_but_namespace_is_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ci_adapter, "_execution_namespace_is_available", lambda: False)

    assert install_github_actions_pid1_adapter(monkeypatch, actual_ready=True)
    renderer = L1Renderer()
    async with renderer:
        assert await renderer.parse_yaml("value: hosted-namespace\n") == {
            "value": "hosted-namespace"
        }


def test_ci_adapter_never_synthesizes_missing_pidfd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(ci_adapter.sys, "platform", "linux")
    monkeypatch.delattr(os, "pidfd_open", raising=False)

    assert install_github_actions_pid1_adapter(monkeypatch, actual_ready=False)
    with pytest.raises(OSError, match="requires pidfd support"):
        process_group._open_pidfd(123)


@pytest.mark.asyncio
@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open"),
    reason="fixed Linux Python pidfd is required",
)
async def test_ci_adapter_runs_default_worker_with_real_pidfd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(ci_adapter.sys, "platform", "linux")
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ci_adapter, "_execution_namespace_is_available", lambda: False)

    assert install_github_actions_pid1_adapter(monkeypatch, actual_ready=False)
    renderer = L1Renderer()
    async with renderer:
        assert await renderer.parse_yaml("value: synthetic-pidfd\n") == {"value": "synthetic-pidfd"}
