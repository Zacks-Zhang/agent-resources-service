from __future__ import annotations

import asyncio
import contextlib
import ctypes
import io
import os
import signal
import socket
import struct
import sys
import time
from array import array
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

import pytest

from ars.plugin_runtime.l1.renderer import process as process_module
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer import sentinel as sentinel_module
from ars.plugin_runtime.l1.renderer.process_group import (
    ProcessGroupSentinel,
    bind_keeper_process_group,
)
from ars.plugin_runtime.l1.renderer.sentinel import (
    KeeperStartupReport,
    read_keeper_report,
    read_worker_started,
)

_KEEPER_PID = 432
_INT32_BYTES = struct.calcsize("!i")
_PROBE_TIMEOUT_SECONDS = 1.0
_PROBE_POLL_SECONDS = 0.005


@dataclass(slots=True)
class _PidfdTransferProbe:
    reader: socket.socket
    keeper_pid_read: int
    outer_pid: int
    keeper_pid: int
    report: KeeperStartupReport | None = None
    outer_reaped: bool = False


def _send_report(
    writer: socket.socket,
    keeper_pid: int = _KEEPER_PID,
    descriptors: list[int] | None = None,
) -> None:
    ancillary = []
    if descriptors:
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", descriptors))]
    writer.sendmsg([struct.pack("!i", keeper_pid)], ancillary)


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


@pytest.mark.asyncio
async def test_non_linux_startup_report_keeps_pid_only_protocol(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "darwin")
    reader, writer = socket.socketpair()
    _send_report(writer)
    try:
        assert await read_keeper_report(
            reader,
            asyncio.get_running_loop().time() + 1,
        ) == KeeperStartupReport(_KEEPER_PID, None)
    finally:
        reader.close()
        writer.close()


@pytest.mark.asyncio
async def test_linux_startup_report_without_pidfd_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "linux")
    reader, writer = socket.socketpair()
    _send_report(writer)
    try:
        with pytest.raises(OSError, match="exactly one keeper pidfd"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()


@pytest.mark.asyncio
async def test_linux_startup_report_rejects_and_closes_multiple_pidfds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "linux")
    reader, writer = socket.socketpair()
    first, first_write = os.pipe()
    second, second_write = os.pipe()
    baseline = _fd_count()
    _send_report(writer, descriptors=[first, second])
    try:
        with pytest.raises(OSError, match="exactly one keeper pidfd"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
        assert _fd_count() == baseline
    finally:
        reader.close()
        writer.close()
        os.close(first)
        os.close(first_write)
        os.close(second)
        os.close(second_write)


@pytest.mark.asyncio
async def test_startup_report_rejects_wrong_control_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "linux")
    reader, writer = socket.socketpair()
    payload = struct.pack("!i", _KEEPER_PID)

    def wrong_control(
        selected: socket.socket,
        size: int,
        ancillary_size: int = 0,
        flags: int = 0,
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        del selected, size, ancillary_size, flags
        return payload, [(socket.SOL_SOCKET, 0xDEAD, b"")], 0, None

    monkeypatch.setattr(socket.socket, "recvmsg", wrong_control)
    writer.sendall(b"x")
    try:
        with pytest.raises(OSError, match="unexpected control message"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()


@pytest.mark.asyncio
async def test_startup_report_rejects_malformed_ancillary_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reader, writer = socket.socketpair()
    payload = struct.pack("!i", _KEEPER_PID)

    def malformed(
        selected: socket.socket,
        size: int,
        ancillary_size: int = 0,
        flags: int = 0,
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        del selected, size, ancillary_size, flags
        return payload, [(socket.SOL_SOCKET, socket.SCM_RIGHTS, b"x")], 0, None

    monkeypatch.setattr(socket.socket, "recvmsg", malformed)
    writer.sendall(b"x")
    try:
        with pytest.raises(OSError, match="malformed pidfd data"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()


@pytest.mark.asyncio
async def test_startup_report_rejects_truncated_ancillary_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reader, writer = socket.socketpair()
    payload = struct.pack("!i", _KEEPER_PID)

    def truncated(
        selected: socket.socket,
        size: int,
        ancillary_size: int = 0,
        flags: int = 0,
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        del selected, size, ancillary_size, flags
        return payload, [], socket.MSG_CTRUNC, None

    monkeypatch.setattr(socket.socket, "recvmsg", truncated)
    writer.sendall(b"x")
    try:
        with pytest.raises(OSError, match="control data was truncated"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()


@pytest.mark.asyncio
async def test_startup_report_rejects_closed_received_pidfd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "linux")
    reader, writer = socket.socketpair()
    payload = struct.pack("!i", _KEEPER_PID)

    def closed_descriptor(
        selected: socket.socket,
        size: int,
        ancillary_size: int = 0,
        flags: int = 0,
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        del selected, size, ancillary_size, flags
        return (
            payload,
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [-1]).tobytes())],
            0,
            None,
        )

    monkeypatch.setattr(socket.socket, "recvmsg", closed_descriptor)
    writer.sendall(b"x")
    try:
        with pytest.raises(OSError, match="invalid keeper pidfd"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()


def test_pidfd_target_parsing_and_mismatch_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "builtins.open",
        lambda *args, **kwargs: io.StringIO("pos:\t0\nPid:\t432\n"),
    )
    assert sentinel_module._pidfd_target_pid(9) == _KEEPER_PID

    monkeypatch.setattr(
        "builtins.open",
        lambda *args, **kwargs: io.StringIO("pos:\t0\n"),
    )
    with pytest.raises(OSError, match="did not report a target PID"):
        sentinel_module._pidfd_target_pid(9)

    reader, writer = os.pipe()
    monkeypatch.setattr(sentinel_module, "_pidfd_target_pid", lambda descriptor: 999)
    try:
        with pytest.raises(OSError, match="invalid keeper pidfd"):
            sentinel_module._validate_received_pidfd(reader, _KEEPER_PID)
    finally:
        os.close(reader)
        os.close(writer)

    reader, writer = os.pipe()
    monkeypatch.setattr(
        sentinel_module,
        "_pidfd_target_pid",
        lambda descriptor: _KEEPER_PID,
    )
    try:
        sentinel_module._validate_received_pidfd(reader, _KEEPER_PID)
    finally:
        os.close(reader)
        os.close(writer)


@pytest.mark.asyncio
async def test_non_linux_report_rejects_unexpected_pidfd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "darwin")
    reader, writer = socket.socketpair()
    descriptor, descriptor_write = os.pipe()
    _send_report(writer, descriptors=[descriptor])
    try:
        with pytest.raises(OSError, match="unexpected pidfd"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()
        os.close(descriptor)
        os.close(descriptor_write)


@pytest.mark.asyncio
async def test_worker_report_rejects_unexpected_control_descriptor() -> None:
    reader, writer = socket.socketpair()
    descriptor, descriptor_write = os.pipe()
    writer.sendmsg(
        [b"W"],
        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [descriptor]))],
    )
    try:
        with pytest.raises(OSError, match="worker report transferred"):
            await read_worker_started(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()
        writer.close()
        os.close(descriptor)
        os.close(descriptor_write)


@pytest.mark.asyncio
async def test_outer_eof_before_report_never_kills_a_numeric_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "linux")

    def fail_numeric_kill(descriptor: int, signum: int) -> None:
        del descriptor, signum
        raise AssertionError("EOF must not produce a numeric PID kill")

    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        fail_numeric_kill,
        raising=False,
    )
    reader, writer = socket.socketpair()
    writer.close()
    try:
        with pytest.raises(OSError, match="closed its startup report"):
            await read_keeper_report(
                reader,
                asyncio.get_running_loop().time() + 1,
            )
    finally:
        reader.close()


def test_bind_keeper_uses_received_descriptor_without_reopening_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer, outer_write = os.pipe()
    keeper, keeper_write = os.pipe()
    owner = ProcessGroupSentinel(100, -1, outer)
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda descriptor: True)

    def fail_reopen(pid: int) -> int:
        del pid
        raise AssertionError("transferred keeper pidfd must not be reopened")

    monkeypatch.setattr(group_module, "_open_pidfd", fail_reopen)
    bind_keeper_process_group(owner, _KEEPER_PID, keeper)
    assert owner.keeper_pid == _KEEPER_PID
    assert owner.keeper_pidfd == keeper
    owner.close()
    os.close(outer_write)
    os.close(keeper_write)


@pytest.mark.asyncio
async def test_socketpair_failure_closes_all_unbound_pipes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = _fd_count()

    def fail_socketpair(*args: object, **kwargs: object) -> tuple[socket.socket, socket.socket]:
        del args, kwargs
        raise OSError("socketpair failed")

    monkeypatch.setattr(process_module.socket, "socketpair", fail_socketpair)
    with pytest.raises(OSError, match="socketpair failed"):
        await process_module.spawn_owned_worker(
            (sys.executable, "-c", "pass"),
            {},
            None,
        )
    assert _fd_count() == baseline


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux pidfd")
def test_real_linux_scm_rights_transfers_the_live_keeper_pidfd() -> None:
    report = _run_pidfd_transfer_probe()
    assert report.pidfd is not None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux pidfd")
def test_pidfd_transfer_failure_reaps_outer_and_keeper_children() -> None:
    baseline_children = _children()
    baseline_fds = _fd_count()

    def fail_before_report(reader: socket.socket) -> KeeperStartupReport:
        del reader
        raise OSError("injected transfer failure")

    with pytest.raises(OSError, match="injected transfer failure"):
        _run_pidfd_transfer_probe(fail_before_report)

    assert _children() == baseline_children
    assert _fd_count() == baseline_fds


def _run_pidfd_transfer_probe(
    receiver: Callable[[socket.socket], KeeperStartupReport] | None = None,
) -> KeeperStartupReport:
    reader, writer = socket.socketpair()
    keeper_pid_read, keeper_pid_write = os.pipe()
    outer_pid = os.fork()
    if outer_pid == 0:
        _run_pidfd_transfer_child(reader, keeper_pid_read, writer, keeper_pid_write)

    writer.close()
    os.close(keeper_pid_write)
    keeper_pid = _read_keeper_pid(keeper_pid_read)
    probe = _PidfdTransferProbe(reader, keeper_pid_read, outer_pid, keeper_pid)
    try:
        probe.report = _receive_pidfd_report(reader) if receiver is None else receiver(reader)
        assert probe.report.pidfd is not None
        group_module._send_pidfd_signal(probe.report.pidfd)
        _, status = _wait_child_reaped(outer_pid)
        probe.outer_reaped = True
        assert os.waitstatus_to_exitcode(status) == 0
        _wait_pid_gone(probe.report.pid)
        assert probe.report.pid == keeper_pid
        return probe.report
    finally:
        _cleanup_pidfd_transfer_probe(probe)


def _run_pidfd_transfer_child(
    reader: socket.socket,
    keeper_pid_read: int,
    writer: socket.socket,
    keeper_pid_write: int,
) -> NoReturn:
    reader.close()
    os.close(keeper_pid_read)
    keeper_pid = -1
    try:
        keeper_pid = _fork_pidfd_keeper(writer, keeper_pid_write)
        os.write(keeper_pid_write, struct.pack("!i", keeper_pid))
        os.close(keeper_pid_write)
        _send_live_keeper_report(writer, keeper_pid)
        os.waitpid(keeper_pid, 0)
        os._exit(0)
    except BaseException:
        _kill_and_reap_direct_child(keeper_pid)
        os._exit(1)


def _fork_pidfd_keeper(writer: socket.socket, keeper_pid_write: int) -> int:
    keeper_pid = os.fork()
    if keeper_pid != 0:
        return keeper_pid
    writer.close()
    os.close(keeper_pid_write)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() == 1:
        os._exit(1)
    while True:
        signal.pause()


def _send_live_keeper_report(writer: socket.socket, keeper_pid: int) -> None:
    pidfd_open = getattr(os, "pidfd_open")  # noqa: B009 - fixed Linux API gate owns absence
    keeper_pidfd = int(pidfd_open(keeper_pid))
    try:
        writer.sendmsg(
            [struct.pack("!i", keeper_pid)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [keeper_pidfd]))],
        )
    finally:
        os.close(keeper_pidfd)
        writer.close()


def _read_keeper_pid(keeper_pid_read: int) -> int:
    raw = os.read(keeper_pid_read, _INT32_BYTES)
    return struct.unpack("!i", raw)[0] if len(raw) == _INT32_BYTES else -1


def _cleanup_pidfd_transfer_probe(probe: _PidfdTransferProbe) -> None:
    if probe.report is not None and probe.report.pidfd is not None:
        os.close(probe.report.pidfd)
    probe.reader.close()
    os.close(probe.keeper_pid_read)
    if not probe.outer_reaped:
        _kill_if_alive(probe.keeper_pid)
        _kill_if_alive(probe.outer_pid)
        with contextlib.suppress(ChildProcessError):
            _wait_child_reaped(probe.outer_pid)
    if probe.keeper_pid > 1:
        with contextlib.suppress(AssertionError):
            _wait_pid_gone(probe.keeper_pid)


def _kill_if_alive(pid: int) -> None:
    if pid > 1:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def _kill_and_reap_direct_child(pid: int) -> None:
    _kill_if_alive(pid)
    if pid > 1:
        with contextlib.suppress(ChildProcessError):
            os.waitpid(pid, 0)


def _receive_pidfd_report(reader: socket.socket) -> KeeperStartupReport:
    async def receive_report() -> KeeperStartupReport:
        deadline = asyncio.get_running_loop().time() + 1
        return await read_keeper_report(reader, deadline)

    return asyncio.run(receive_report())


def _wait_child_reaped(
    pid: int,
    timeout: float = _PROBE_TIMEOUT_SECONDS,
) -> tuple[int, int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        reaped, status = os.waitpid(pid, os.WNOHANG)
        if reaped == pid:
            return reaped, status
        time.sleep(_PROBE_POLL_SECONDS)
    raise AssertionError(f"child PID {pid} was not reaped")


def _wait_pid_gone(pid: int, timeout: float = _PROBE_TIMEOUT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not os.path.exists(f"/proc/{pid}"):
            return
        time.sleep(_PROBE_POLL_SECONDS)
    raise AssertionError(f"PID {pid} still exists")


def _children() -> list[int]:
    path = f"/proc/{os.getpid()}/task/{os.getpid()}/children"
    return sorted(int(value) for value in Path(path).read_text(encoding="ascii").split())
