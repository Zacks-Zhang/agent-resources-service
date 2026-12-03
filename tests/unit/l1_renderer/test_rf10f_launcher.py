from __future__ import annotations

import asyncio
import json
import os
import runpy
import stat
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
    identity_monitor,
    launcher,
    reaper,
    supervisor,
)
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.supervisor import _Job

_NAMESPACE_INODE = 30
_PID1_STARTTIME = 40
_READINESS_NONCE_LENGTH = 32
_NONROOT_ID = 1000
_IDENTITY_FD = 9
_LAUNCHER_UNAVAILABLE_EXIT = 2
_EXPECTED_PASS_FD_COUNT = 5


@dataclass(frozen=True)
class _ReadPayloadCase:
    raw: bytes
    mode: int = stat.S_IFREG | 0o600
    uid: int = 0
    descriptor: str = "/memfd:ars-l1-pid1-identity (deleted)"
    seals: int = launcher._REQUIRED_SEALS
    message: str = ""


def _capability() -> reaper.Pid1ReaperCapability:
    return reaper.Pid1ReaperCapability(
        required=True,
        ready=True,
        pid1_comm="docker-init",
        matched_reaper="docker-init",
        executable_path="/usr/sbin/docker-init",
        device=10,
        inode=20,
        mode=0o100755,
        uid=0,
        pid_namespace_inode=_NAMESPACE_INODE,
        pid1_starttime=_PID1_STARTTIME,
        source="proc",
        readiness_nonce="0" * _READINESS_NONCE_LENGTH,
        monitor_socket_name="ars-l1-pid1-monitor-" + "0" * _READINESS_NONCE_LENGTH,
    )


def test_rf10f_launcher_payload_binds_namespace_starttime_and_executable() -> None:
    payload = json.loads(launcher._identity_payload(_capability()))

    assert payload["schema_version"] == 1
    assert payload["ready"] is True
    assert payload["pid_namespace_inode"] == _NAMESPACE_INODE
    assert payload["pid1_starttime"] == _PID1_STARTTIME
    assert payload["executable_path"] == "/usr/sbin/docker-init"
    assert (payload["device"], payload["inode"], payload["mode"], payload["uid"]) == (
        10,
        20,
        0o100755,
        0,
    )
    assert len(payload["readiness_nonce"]) == _READINESS_NONCE_LENGTH


def test_rf10f_launcher_payload_rejects_incomplete_capability() -> None:
    incomplete = reaper.Pid1ReaperCapability(True, False, "docker-init", None)

    with pytest.raises(RuntimeError, match="requires a ready PID1"):
        launcher._identity_payload(incomplete)


def test_rf10f_install_identity_uses_sealed_inheritable_memfd(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = tmp_path / "identity"

    def create(_name: str, _flags: int) -> int:
        return os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)

    monkeypatch.setattr(launcher.platform, "system", lambda: "Linux")
    monkeypatch.setattr(launcher.os, "memfd_create", create, raising=False)
    monkeypatch.setattr(launcher.fcntl, "fcntl", lambda fd, command, value=0: value)
    monkeypatch.delenv(reaper.PID1_IDENTITY_FD_ENV, raising=False)

    fd = launcher.install_trusted_identity(_capability())
    try:
        payload = json.loads(os.pread(fd, 4096, 0))
        assert payload["pid1_comm"] == "docker-init"
        assert os.get_inheritable(fd)
        assert os.environ[reaper.PID1_IDENTITY_FD_ENV] == str(fd)
    finally:
        os.close(fd)
        monkeypatch.delenv(reaper.PID1_IDENTITY_FD_ENV, raising=False)


def test_rf10f_install_identity_rejects_platform_budget_and_short_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(launcher.platform, "system", lambda: "Darwin")
    with pytest.raises(RuntimeError, match="requires Linux"):
        launcher.install_trusted_identity(_capability())

    monkeypatch.setattr(launcher.platform, "system", lambda: "Linux")
    monkeypatch.setattr(launcher.os, "memfd_create", lambda name, flags: 1, raising=False)
    monkeypatch.setattr(launcher, "_identity_payload", lambda capability: b"x" * 4097)
    with pytest.raises(RuntimeError, match="byte budget"):
        launcher.install_trusted_identity(_capability())

    closed: list[int] = []
    monkeypatch.setattr(launcher, "_identity_payload", lambda capability: b"payload")
    monkeypatch.setattr(launcher.os, "memfd_create", lambda name, flags: 77, raising=False)
    monkeypatch.setattr(launcher.os, "write", lambda fd, value: 0)
    monkeypatch.setattr(launcher.os, "close", closed.append)
    with pytest.raises(OSError, match="short trusted launcher"):
        launcher.install_trusted_identity(_capability())
    assert closed == [77]


def _read_payload_from_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: _ReadPayloadCase,
) -> dict[str, object]:
    path = tmp_path / "payload"
    path.write_bytes(case.raw)
    fd = os.open(path, os.O_RDONLY)
    try:
        monkeypatch.setattr(
            launcher.os,
            "fstat",
            lambda _fd: SimpleNamespace(st_mode=case.mode, st_uid=case.uid),
        )
        monkeypatch.setattr(launcher.os, "readlink", lambda _path: case.descriptor)
        monkeypatch.setattr(launcher.fcntl, "fcntl", lambda _fd, command: case.seals)
        return launcher._read_payload(fd)
    finally:
        os.close(fd)


def test_rf10f_read_identity_payload_accepts_valid_sealed_memory(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    raw = launcher._identity_payload(_capability())

    payload = _read_payload_from_file(monkeypatch, tmp_path, _ReadPayloadCase(raw=raw))

    assert payload["pid1_starttime"] == _PID1_STARTTIME


@pytest.mark.parametrize(
    "case",
    [
        _ReadPayloadCase(
            raw=raw,
            mode=mode,
            uid=uid,
            descriptor=descriptor,
            seals=seals,
            message=message,
        )
        for mode, uid, descriptor, seals, raw, message in [
            (
                stat.S_IFDIR | 0o700,
                0,
                "/memfd:ars-l1-pid1-identity (deleted)",
                0,
                b"{}",
                "root-owned regular",
            ),
            (
                stat.S_IFREG | 0o600,
                1000,
                "/memfd:ars-l1-pid1-identity (deleted)",
                0,
                b"{}",
                "root-owned regular",
            ),
            (
                stat.S_IFREG | 0o600,
                0,
                "/tmp/identity",
                0,
                b"{}",
                "expected memfd",
            ),
            (
                stat.S_IFREG | 0o600,
                0,
                "/memfd:ars-l1-pid1-identity (deleted)",
                1,
                b"{}",
                "not fully sealed",
            ),
            (
                stat.S_IFREG | 0o600,
                0,
                "/memfd:ars-l1-pid1-identity (deleted)",
                launcher._REQUIRED_SEALS,
                b"",
                "invalid byte length",
            ),
            (
                stat.S_IFREG | 0o600,
                0,
                "/memfd:ars-l1-pid1-identity (deleted)",
                launcher._REQUIRED_SEALS,
                b"x" * 4097,
                "invalid byte length",
            ),
            (
                stat.S_IFREG | 0o600,
                0,
                "/memfd:ars-l1-pid1-identity (deleted)",
                launcher._REQUIRED_SEALS,
                b"[]",
                "shape mismatch",
            ),
        ]
    ],
)
def test_rf10f_read_identity_payload_rejects_untrusted_storage(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: _ReadPayloadCase,
) -> None:
    with pytest.raises(ValueError, match=case.message):
        _read_payload_from_file(monkeypatch, tmp_path, case)


def test_rf10f_read_identity_payload_rejects_invalid_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    with pytest.raises(json.JSONDecodeError):
        _read_payload_from_file(monkeypatch, tmp_path, _ReadPayloadCase(raw=b"{"))


def test_rf10f_launcher_capability_accepts_matching_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = json.loads(launcher._identity_payload(_capability()))
    monkeypatch.setattr(launcher, "pid_namespace_inode", lambda: _NAMESPACE_INODE)
    monkeypatch.setattr(launcher, "pid1_starttime", lambda: _PID1_STARTTIME)
    monkeypatch.setattr(
        launcher,
        "_executable_identity",
        lambda path: reaper._ExecutableIdentity(
            "docker-init", "/usr/sbin/docker-init", 10, 20, 0o100755, 0
        ),
    )

    capability = launcher._launcher_capability(payload, 9)

    assert capability is not None
    assert capability.ready
    assert capability.identity_fd == _IDENTITY_FD
    assert capability.source == "trusted-launcher"


@pytest.mark.parametrize("field", ["pid_namespace_inode", "pid1_starttime"])
def test_rf10f_launcher_rejects_namespace_or_starttime_reuse(
    field: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = json.loads(launcher._identity_payload(_capability()))
    payload[field] += 1
    monkeypatch.setattr(launcher, "pid_namespace_inode", lambda: _NAMESPACE_INODE)
    monkeypatch.setattr(launcher, "pid1_starttime", lambda: _PID1_STARTTIME)
    monkeypatch.setattr(
        launcher,
        "_executable_identity",
        lambda path: reaper._ExecutableIdentity(
            "docker-init", "/usr/sbin/docker-init", 10, 20, 0o100755, 0
        ),
    )

    assert launcher._launcher_capability(payload, 9) is None


def test_rf10f_detect_launcher_identity_reads_inherited_sealed_fd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capability = _capability()
    monkeypatch.setenv(reaper.PID1_IDENTITY_FD_ENV, "9")
    monkeypatch.setattr(launcher, "_read_payload", lambda fd: {"fd": fd})
    monkeypatch.setattr(launcher, "_launcher_capability", lambda payload, fd: capability)
    monkeypatch.setattr(launcher.identity_monitor, "query", lambda name: b"{}\n")

    assert launcher.detect_launcher_identity() is capability


def test_rf10f_detect_launcher_identity_fails_closed_for_bad_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(reaper.PID1_IDENTITY_FD_ENV, "not-numeric")
    monkeypatch.setattr(launcher, "_read_payload", lambda fd: (_ for _ in ()).throw(OSError()))

    capability = launcher.detect_launcher_identity()

    assert not capability.ready
    assert capability.source == "trusted-launcher"
    assert capability.identity_fd == -1


@pytest.mark.parametrize("raw_fd", ["9" * 100, "", "-1"])
def test_rf10f_detect_launcher_identity_rejects_invalid_fd_encoding(
    raw_fd: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(reaper.PID1_IDENTITY_FD_ENV, raw_fd)

    capability = launcher.detect_launcher_identity()

    assert not capability.ready
    assert capability.source == "trusted-launcher"


def test_rf10f_monitor_identity_change_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sealed = _capability()
    assert sealed.inode is not None
    changed = replace(sealed, inode=sealed.inode + 1)
    answers = iter([sealed, changed])
    monkeypatch.setenv(reaper.PID1_IDENTITY_FD_ENV, str(_IDENTITY_FD))
    monkeypatch.setattr(launcher, "_read_payload", lambda fd: {})
    monkeypatch.setattr(launcher, "_launcher_capability", lambda payload, fd: next(answers))
    monkeypatch.setattr(identity_monitor, "query", lambda name: b"{}\n")

    capability = launcher.detect_launcher_identity()

    assert not capability.ready


def test_rf10f_invalid_sealed_identity_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(reaper.PID1_IDENTITY_FD_ENV, str(_IDENTITY_FD))
    monkeypatch.setattr(launcher, "_read_payload", lambda fd: {})
    monkeypatch.setattr(launcher, "_launcher_capability", lambda payload, fd: None)

    capability = launcher.detect_launcher_identity()

    assert not capability.ready
    assert capability.identity_fd == _IDENTITY_FD


@pytest.mark.parametrize(("uid", "gid"), [(0, 1000), (1000, 0)])
def test_rf10f_drop_privileges_rejects_root_target(uid: int, gid: int) -> None:
    with pytest.raises(ValueError, match="must be non-root"):
        launcher._drop_privileges(uid, gid)


def test_rf10f_drop_privileges_executes_root_drop_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    groups: list[list[int]] = []
    euid = iter([0, _NONROOT_ID])

    class Libc:
        @staticmethod
        def setresgid(gid: int, effective: int, saved: int) -> int:
            assert (gid, effective, saved) == (_NONROOT_ID, _NONROOT_ID, _NONROOT_ID)
            return 0

        @staticmethod
        def setresuid(uid: int, effective: int, saved: int) -> int:
            assert (uid, effective, saved) == (_NONROOT_ID, _NONROOT_ID, _NONROOT_ID)
            return 0

    monkeypatch.setattr(launcher.os, "geteuid", lambda: next(euid))
    monkeypatch.setattr(launcher.os, "getegid", lambda: _NONROOT_ID)
    monkeypatch.setattr(launcher.os, "setgroups", groups.append)
    monkeypatch.setattr(launcher.ctypes, "CDLL", lambda *args, **kwargs: Libc())
    monkeypatch.setattr(launcher, "apply_no_new_privs", lambda: True)

    launcher._drop_privileges(_NONROOT_ID, _NONROOT_ID)

    assert groups == [[]]


def test_rf10f_drop_privileges_fails_when_system_drop_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Libc:
        @staticmethod
        def setresgid(gid: int, effective: int, saved: int) -> int:
            del gid, effective, saved
            return -1

    monkeypatch.setattr(launcher.os, "geteuid", lambda: 0)
    monkeypatch.setattr(launcher.os, "setgroups", lambda groups: None)
    monkeypatch.setattr(launcher.ctypes, "CDLL", lambda *args, **kwargs: Libc())
    monkeypatch.setattr(launcher.ctypes, "get_errno", lambda: 1)

    with pytest.raises(OSError, match="privilege drop failed"):
        launcher._drop_privileges(_NONROOT_ID, _NONROOT_ID)


def test_rf10f_drop_privileges_rejects_nonroot_launcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(launcher.os, "geteuid", lambda: _NONROOT_ID)

    with pytest.raises(PermissionError, match="must start as root"):
        launcher._drop_privileges(_NONROOT_ID, _NONROOT_ID)


def test_rf10f_drop_privileges_requires_effective_and_no_new_privs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Libc:
        @staticmethod
        def setresgid(gid: int, effective: int, saved: int) -> int:
            del gid, effective, saved
            return 0

        @staticmethod
        def setresuid(uid: int, effective: int, saved: int) -> int:
            del uid, effective, saved
            return 0

    euid = iter([0, 1001])
    monkeypatch.setattr(launcher.os, "setgroups", lambda groups: None)
    monkeypatch.setattr(launcher.ctypes, "CDLL", lambda *args, **kwargs: Libc())
    monkeypatch.setattr(launcher.os, "geteuid", lambda: next(euid))
    monkeypatch.setattr(launcher.os, "getegid", lambda: _NONROOT_ID)
    with pytest.raises(PermissionError, match="did not take effect"):
        launcher._drop_privileges(_NONROOT_ID, _NONROOT_ID)

    euid = iter([0, _NONROOT_ID])
    monkeypatch.setattr(launcher.os, "geteuid", lambda: next(euid))
    monkeypatch.setattr(launcher, "apply_no_new_privs", lambda: False)
    with pytest.raises(PermissionError, match="no_new_privs"):
        launcher._drop_privileges(_NONROOT_ID, _NONROOT_ID)


def test_rf10f_main_executes_target_after_installing_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[str, object]] = []
    monkeypatch.setattr(launcher.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        launcher,
        "detect_pid1_reaper",
        lambda: events.append(("detect", 1)) or _capability(),
    )
    monkeypatch.setattr(
        launcher,
        "install_trusted_identity",
        lambda capability, payload: events.append(("install", capability)) or 9,
    )
    monkeypatch.setattr(
        launcher.identity_monitor,
        "start_monitor",
        lambda *args, **kwargs: events.append(("monitor", kwargs)) or 10,
    )
    monkeypatch.setattr(
        launcher,
        "_drop_privileges",
        lambda uid, gid: events.append(("drop", (uid, gid))),
    )
    monkeypatch.setattr(
        launcher.os,
        "execvpe",
        lambda command, argv, environment: events.append(("exec", (command, argv, environment))),
    )

    code = launcher.main(
        [
            "--uid",
            str(_NONROOT_ID),
            "--gid",
            str(_NONROOT_ID),
            "--",
            "python",
            "-c",
            "pass",
        ]
    )

    assert code == 0
    assert [event[0] for event in events] == ["detect", "install", "monitor", "drop", "exec"]
    command = cast(tuple[str, list[str], dict[str, str]], events[-1][1])
    assert command[1] == ["python", "-c", "pass"]


def test_rf10f_main_returns_unavailable_without_internal_text(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(launcher.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        launcher,
        "detect_pid1_reaper",
        lambda: (_ for _ in ()).throw(RuntimeError("socket=/secret")),
    )

    code = launcher.main(["--uid", str(_NONROOT_ID), "--gid", str(_NONROOT_ID), "--", "python"])

    captured = capsys.readouterr()
    assert code == _LAUNCHER_UNAVAILABLE_EXIT
    assert "RuntimeError" in captured.err
    assert "socket=/secret" not in captured.err


def test_rf10f_main_rejects_nonroot_start_before_detection(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(launcher.os, "geteuid", lambda: _NONROOT_ID)

    def unexpected_detection() -> reaper.Pid1ReaperCapability:
        raise AssertionError("non-root launcher must fail before detector I/O")

    monkeypatch.setattr(launcher, "detect_pid1_reaper", unexpected_detection)

    code = launcher.main(["--uid", str(_NONROOT_ID), "--gid", str(_NONROOT_ID), "--", "python"])

    captured = capsys.readouterr()
    assert code == _LAUNCHER_UNAVAILABLE_EXIT
    assert "PermissionError" in captured.err


def test_rf10f_main_requires_target_command() -> None:
    with pytest.raises(SystemExit):
        launcher.main(["--uid", str(_NONROOT_ID), "--gid", str(_NONROOT_ID)])


def test_rf10f_module_entrypoint_executes_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "argv", ["ars.plugin_runtime.l1.renderer.launcher"])

    with pytest.raises(SystemExit):
        runpy.run_module(
            "ars.plugin_runtime.l1.renderer.launcher",
            run_name="__main__",
            alter_sys=False,
        )


@pytest.mark.asyncio
async def test_rf10f_supervisor_passes_launcher_identity_to_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    identity = replace(_capability(), identity_fd=9, source="trusted-launcher")
    seen: dict[str, object] = {}

    async def reject_spawn(*args: object, **kwargs: object) -> object:
        seen["args"] = args
        seen.update(kwargs)
        raise OSError("stop after spawn boundary")

    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: identity)
    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", reject_spawn)
    renderer = L1Renderer(RendererLimits(wall_time_seconds=1.0))
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 1,
    )
    with pytest.raises(RendererError) as error:
        await renderer._execute(job)
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    pass_fds = cast(tuple[int, ...], seen["pass_fds"])
    assert _IDENTITY_FD in pass_fds
    assert len(pass_fds) == _EXPECTED_PASS_FD_COUNT
    environment = cast(dict[str, str], seen["env"])
    assert environment[reaper.PID1_IDENTITY_FD_ENV] == "9"


@pytest.mark.parametrize(
    "field",
    ["executable_path", "device", "inode", "mode", "uid"],
)
def test_rf10f_launcher_rejects_executable_identity_reuse(
    field: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = json.loads(launcher._identity_payload(_capability()))
    payload[field] = "/usr/bin/tini" if field == "executable_path" else payload[field] + 1
    monkeypatch.setattr(launcher, "pid_namespace_inode", lambda: _NAMESPACE_INODE)
    monkeypatch.setattr(launcher, "pid1_starttime", lambda: _PID1_STARTTIME)
    monkeypatch.setattr(
        launcher,
        "_executable_identity",
        lambda path: reaper._ExecutableIdentity(
            "docker-init", "/usr/sbin/docker-init", 10, 20, 0o100755, 0
        ),
    )

    assert launcher._launcher_capability(payload, 9) is None


def test_rf10f_invalid_launcher_identity_never_falls_back_to_mutable_proc_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reaper.platform, "system", lambda: "Linux")
    monkeypatch.setenv(reaper.PID1_IDENTITY_FD_ENV, "not-a-descriptor")

    def unexpected_proc_identity() -> reaper._Pid1Identity:
        raise AssertionError("invalid launcher transport must not use proc names")

    monkeypatch.setattr(reaper, "_read_pid1_identity", unexpected_proc_identity)

    capability = reaper.detect_pid1_reaper()

    assert capability.required
    assert not capability.ready
    assert capability.source == "trusted-launcher"


def test_rf10f_direct_proc_identity_requires_namespace_and_starttime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reaper.platform, "system", lambda: "Linux")
    monkeypatch.delenv(reaper.PID1_IDENTITY_FD_ENV, raising=False)
    monkeypatch.setattr(
        reaper,
        "_read_pid1_identity",
        lambda: reaper._Pid1Identity(
            "docker-init",
            "/usr/sbin/docker-init",
            Path("/usr/sbin/docker-init"),
        ),
    )
    monkeypatch.setattr(
        reaper,
        "_executable_identity",
        lambda path: reaper._ExecutableIdentity("docker-init", str(path), 10, 20, 0o100755, 0),
    )
    monkeypatch.setattr(reaper, "pid_namespace_inode", lambda: _NAMESPACE_INODE)
    monkeypatch.setattr(reaper, "pid1_starttime", lambda: _PID1_STARTTIME)

    capability = reaper.detect_pid1_reaper()

    assert capability.ready
    assert capability.executable_identity == (
        "/usr/sbin/docker-init",
        10,
        20,
        0o100755,
        0,
        _NAMESPACE_INODE,
        _PID1_STARTTIME,
    )
    assert capability.readiness_nonce is not None
    assert capability.source == "proc"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", True),
        ("schema_version", 2),
        ("ready", False),
        ("pid1_comm", None),
        ("readiness_nonce", None),
        ("readiness_nonce", "short"),
        ("readiness_nonce", "z" * _READINESS_NONCE_LENGTH),
        ("device", 0),
        ("inode", True),
        ("mode", 0),
        ("pid_namespace_inode", 0),
        ("pid1_starttime", 0),
        ("uid", -1),
        ("uid", True),
        ("executable_path", None),
    ],
)
def test_rf10f_launcher_capability_rejects_invalid_payload_fields(
    field: str,
    value: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = json.loads(launcher._identity_payload(_capability()))
    payload[field] = value
    monkeypatch.setattr(launcher, "pid_namespace_inode", lambda: _NAMESPACE_INODE)
    monkeypatch.setattr(launcher, "pid1_starttime", lambda: _PID1_STARTTIME)
    monkeypatch.setattr(
        launcher,
        "_executable_identity",
        lambda path: reaper._ExecutableIdentity(
            "docker-init", "/usr/sbin/docker-init", 10, 20, 0o100755, 0
        ),
    )
    assert launcher._launcher_capability(payload, 9) is None
