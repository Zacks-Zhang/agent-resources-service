from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.renderer import reaper as reaper_module
from ars.plugin_runtime.l1.renderer import supervisor as supervisor_module
from ars.plugin_runtime.l1.renderer.reaper import (
    Pid1ReaperCapability,
    detect_pid1_reaper,
    known_pid1_reaper,
)

_PID1_STARTTIME = 12345


def _raise_missing_exe(self: Path, *, strict: bool = False) -> Path:
    del self, strict
    raise OSError("missing exe")


@pytest.mark.parametrize(
    "name",
    [
        "catatonit",
        "docker-init",
        "dumb-init",
        "init",
        "runit",
        "runsvdir",
        "s6-svscan",
        "systemd",
        "tini",
    ],
)
def test_known_pid1_reapers_are_explicit(name: str) -> None:
    assert known_pid1_reaper(name, "") == name
    assert known_pid1_reaper("", f"/usr/bin/{name}") == name


def test_unknown_and_shell_pid1_are_rejected() -> None:
    assert known_pid1_reaper("python", "/usr/local/bin/python") is None
    assert known_pid1_reaper("sh", "/bin/sh") is None


def test_non_linux_does_not_require_pid1_reaper(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ars.plugin_runtime.l1.renderer.reaper.platform.system", lambda: "Darwin")
    capability = detect_pid1_reaper()
    assert not capability.required
    assert capability.ready
    assert capability.matched_reaper is None
    assert capability.as_dict()["ready"] is True


def test_linux_pid1_detection_uses_proc_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ars.plugin_runtime.l1.renderer.reaper.platform.system", lambda: "Linux")
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.reaper._read_pid1_identity",
        lambda: reaper_module._Pid1Identity(
            "docker-init", "/sbin/docker-init", Path("/usr/sbin/docker-init")
        ),
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.reaper._executable_identity",
        lambda path: reaper_module._ExecutableIdentity(
            "docker-init", str(path), 10, 20, 0o100755, 0
        ),
    )
    monkeypatch.setattr(reaper_module, "pid_namespace_inode", lambda: 30)
    monkeypatch.setattr(reaper_module, "pid1_starttime", lambda: 40)
    ready = detect_pid1_reaper()
    assert ready.required and ready.ready
    assert ready.matched_reaper == "docker-init"
    expected_nonce = reaper_module._direct_readiness_nonce(
        reaper_module._ExecutableIdentity(
            "docker-init", "/usr/sbin/docker-init", 10, 20, 0o100755, 0
        ),
        30,
        40,
    )
    assert ready.identity == (
        "/usr/sbin/docker-init",
        10,
        20,
        0o100755,
        0,
        30,
        40,
        expected_nonce,
    )

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.reaper._read_pid1_identity",
        lambda: reaper_module._Pid1Identity("python", "/usr/bin/python", Path("/usr/bin/python")),
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.reaper._executable_identity",
        lambda path: None,
    )
    missing = detect_pid1_reaper()
    assert missing.required and not missing.ready
    assert missing.matched_reaper is None


def test_pid1_comm_read_error_falls_back_to_empty_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reaper_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        reaper_module.Path,
        "read_text",
        lambda self, *args, **kwargs: (_ for _ in ()).throw(OSError("missing comm")),
    )
    monkeypatch.setattr(reaper_module.Path, "read_bytes", lambda self: b"")
    monkeypatch.setattr(reaper_module.Path, "resolve", _raise_missing_exe)
    identity = reaper_module._read_pid1_identity()
    assert (identity.comm, identity.argv0, identity.executable) == ("", "", None)
    capability = detect_pid1_reaper()
    assert capability.required
    assert not capability.ready
    assert capability.pid1_comm == ""


def test_pid1_starttime_parse_accepts_numeric_and_rejects_malformed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def stat_line(value: str) -> str:
        fields = ["S", *(["0"] * 18), value]
        return f"1 (init) {' '.join(fields)}"

    monkeypatch.setattr(Path, "read_text", lambda self: stat_line(str(_PID1_STARTTIME)))
    assert reaper_module.pid1_starttime() == _PID1_STARTTIME

    monkeypatch.setattr(Path, "read_text", lambda self: stat_line("not-an-int"))
    assert reaper_module.pid1_starttime() is None


def test_pid_namespace_stat_failure_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        Path,
        "stat",
        lambda self: (_ for _ in ()).throw(OSError("namespace unavailable")),
    )
    assert reaper_module.pid_namespace_inode() is None


def test_identity_verifier_rejects_unready_cache_without_detector() -> None:
    cached = Pid1ReaperCapability(True, False, "missing", None)

    def unexpected_detector() -> Pid1ReaperCapability:
        raise AssertionError("unready cache must not invoke the detector")

    assert not reaper_module.verify_pid1_reaper_identity(
        cached,
        unexpected_detector,
    )


def test_invalid_utf8_comm_is_diagnostic_and_starttime_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def invalid_utf8(self: Path) -> str:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid")

    monkeypatch.setattr(Path, "read_text", invalid_utf8)
    identity = reaper_module._read_pid1_identity()

    assert identity.comm == ""
    assert reaper_module.pid1_starttime() is None


def test_pid1_cmdline_read_error_preserves_comm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reaper_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(reaper_module.Path, "read_text", lambda self: "python\n")
    monkeypatch.setattr(
        reaper_module.Path,
        "read_bytes",
        lambda self: (_ for _ in ()).throw(OSError("missing cmdline")),
    )
    monkeypatch.setattr(reaper_module.Path, "resolve", _raise_missing_exe)
    identity = reaper_module._read_pid1_identity()
    assert (identity.comm, identity.argv0, identity.executable) == ("python", "", None)
    capability = detect_pid1_reaper()
    assert capability.required
    assert not capability.ready


def test_empty_pid1_cmdline_has_no_reaper_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reaper_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(reaper_module.Path, "read_text", lambda self: "\n")
    monkeypatch.setattr(reaper_module.Path, "read_bytes", lambda self: b"")
    monkeypatch.setattr(reaper_module.Path, "resolve", _raise_missing_exe)
    identity = reaper_module._read_pid1_identity()
    assert (identity.comm, identity.argv0, identity.executable) == ("", "", None)
    capability = detect_pid1_reaper()
    assert capability.required
    assert not capability.ready


def test_missing_pid1_reaper_blocks_supervisor_before_spawn(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    marker = tmp_path / "worker-ran"
    code = f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')"
    monkeypatch.setattr(supervisor_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        supervisor_module,
        "detect_pid1_reaper",
        lambda: Pid1ReaperCapability(True, False, "python", None),
    )
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", code))

    async def run() -> None:
        async def parse() -> object:
            return await renderer.parse_yaml("value: no\n")

        async def compile_template() -> object:
            return await renderer.compile("{{ value }}")

        async def render_invalid() -> object:
            return await renderer.render(cast(Any, object()), {})

        operations = (parse, compile_template, render_invalid)
        with pytest.raises(RendererError) as enter:
            async with renderer:
                pass
        assert enter.value.code is ErrorCode.UNAVAILABLE
        for operation in operations:
            with pytest.raises(RendererError) as error:
                await operation()
            assert error.value.code is ErrorCode.UNAVAILABLE
        await renderer.close()
        await renderer.close()
        for operation in operations:
            with pytest.raises(RendererError) as error:
                await operation()
            assert error.value.code is ErrorCode.UNAVAILABLE

    asyncio.run(run())
    assert not marker.exists()
