from __future__ import annotations

import asyncio
import errno
import json
import os
import pickle
import signal
import socket
import struct
import sys
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import ipc as ipc_module
from ars.plugin_runtime.l1.renderer import process as process_module
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer import sandbox
from ars.plugin_runtime.l1.renderer import sentinel as sentinel_module
from ars.plugin_runtime.l1.renderer.errors import ErrorCode, RendererError
from ars.plugin_runtime.l1.renderer.execution import public_error_code
from ars.plugin_runtime.l1.renderer.ipc import (
    IpcOverrun,
    OutputOverrun,
    ProtocolFailure,
    WorkerExit,
    drain_stderr,
    exchange_worker,
    read_response,
)
from ars.plugin_runtime.l1.renderer.limits import RendererLimits
from ars.plugin_runtime.l1.renderer.models import CompiledTemplate, template_digest
from ars.plugin_runtime.l1.renderer.process import read_worker_exit
from ars.plugin_runtime.l1.renderer.process_group import (
    ProcessGroupCleanupError,
    ProcessGroupSentinel,
    bind_keeper_process_group,
    bind_process_group,
    kill_owned_process_group,
    reap_process,
    revoke_keeper_process_group,
    settle_exchange,
    wait_process_group_gone,
    wait_process_reaped,
)
from ars.plugin_runtime.l1.renderer.protocol import MAX_REQUEST_BYTES, encode_request, json_bytes
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.sentinel import (
    KeeperStartupReport,
    read_keeper_report,
    read_worker_started,
)

EXPECTED_AST_NODES = 3
_SENTINEL_PID = 321
_KEEPER_PID = 322
_MIN_STARTUP_READ_CALLS = 2
_PIDFD = 77
_WAIT_CALL_COUNT = 2
_WORKER_EXIT_STATUS = 7


async def _response(data: bytes, *, ipc: int = 4096, output: int = 4096) -> object:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return await read_response(reader, ipc_limit=ipc, output_limit=output)


@pytest.mark.asyncio
async def test_ipc_accepts_result_and_chunked_render_frames() -> None:
    assert await _response(b'{"event":"result","value":{"ok":true}}\n') == {"ok": True}
    rendered = await _response(
        b'{"event":"start"}\n'
        b'{"event":"chunk","data":"one"}\n'
        b'{"event":"chunk","data":"two"}\n'
        b'{"event":"end"}\n'
    )
    assert rendered == "onetwo"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data",
    [
        b'{"event":"result","value":"\\ud800"}\n',
        b'{"event":"result","value":["\\udc00"]}\n',
        b'{"event":"start"}\n{"event":"chunk","data":"\\ud800"}\n',
    ],
)
async def test_ipc_rejects_unencodable_surrogates_at_the_frame_boundary(data: bytes) -> None:
    with pytest.raises(ProtocolFailure):
        await _response(data)


@pytest.mark.asyncio
async def test_ipc_accepts_valid_unicode_in_result_and_chunk_frames() -> None:
    assert await _response(b'{"event":"result","value":"\\ud83d\\ude00"}\n') == "😀"
    assert (
        await _response(
            b'{"event":"start"}\n{"event":"chunk","data":"\\ud83d\\ude00"}\n{"event":"end"}\n'
        )
        == "😀"
    )


@pytest.mark.asyncio
async def test_ipc_large_frame_scans_from_the_previous_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    find_starts: list[int] = []

    class RecordingBuffer:
        def __init__(self) -> None:
            self.data = bytearray()

        def extend(self, data: bytes) -> None:
            self.data.extend(data)

        def find(self, sub: bytes, start: int = 0) -> int:
            find_starts.append(start)
            return self.data.find(sub, start)

        def __delitem__(self, item: slice) -> None:
            del self.data[item]

        def __getitem__(self, item: slice) -> bytes:
            return bytes(self.data[item])

        def __len__(self) -> int:
            return len(self.data)

    buffer = RecordingBuffer()
    monkeypatch.setattr(ipc_module, "bytearray", lambda: buffer, raising=False)
    value = "x" * (32 * 1024)
    data = json.dumps({"event": "result", "value": value}).encode() + b"\n"

    result = await _response(data, ipc=len(data))

    assert result == value
    assert find_starts[:5] == [0, 8192, 16384, 24576, 32768]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data",
    [
        b'{"event":"error","extra":1}\n',
        b'{"event":"error","code":"unknown"}\n',
        b'{"event":"error","code":"resource_exhausted","cause":"disk"}\n',
        b'{"event":"start"}\n{"event":"result","value":1}\n',
        b'{"event":"result","value":1}\n{"event":"result","value":2}\n',
        b'{"event":"chunk","data":"x"}\n',
        b'{"event":"start"}\n{"event":"chunk","data":1}\n',
        b'{"event":"unknown"}\n',
        b'{"event":"result","value":1}',
    ],
)
async def test_ipc_protocol_failures_are_strict(data: bytes) -> None:
    with pytest.raises(ProtocolFailure):
        await _response(data)


@pytest.mark.asyncio
async def test_ipc_limits_and_empty_stream() -> None:
    with pytest.raises(IpcOverrun):
        await _response(b"x" * 20, ipc=10)
    with pytest.raises(OutputOverrun):
        await _response(
            b'{"event":"start"}\n{"event":"chunk","data":"toolong"}\n',
            output=3,
        )
    with pytest.raises(ProtocolFailure):
        await _response(b"")


@pytest.mark.asyncio
async def test_stderr_is_drained() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"x" * 20_000)
    reader.feed_eof()
    assert await drain_stderr(reader) is None


async def _exchange_with_connection_reset(
    monkeypatch: pytest.MonkeyPatch,
    status_reader: Callable[[int], Any],
    *,
    failure_phase: str = "write",
) -> None:
    release = asyncio.Event()

    async def reset_write(*args: object, **kwargs: object) -> None:
        del args, kwargs
        if failure_phase == "write":
            raise ConnectionResetError("worker input pipe reset")

    async def pending_read(*args: object, **kwargs: object) -> object:
        del args, kwargs
        if failure_phase == "read":
            raise ConnectionResetError("worker output pipe reset")
        await release.wait()
        return None

    async def drained(stream: object) -> None:
        del stream

    monkeypatch.setattr(ipc_module, "write_request", reset_write)
    monkeypatch.setattr(ipc_module, "read_response", pending_read)
    monkeypatch.setattr(ipc_module, "drain_stderr", drained)
    monkeypatch.setattr(ipc_module, "read_worker_exit", status_reader)
    process = SimpleNamespace(stdin=object(), stdout=object(), stderr=object())
    try:
        await exchange_worker(
            cast(Any, process),
            RendererRequest("parse_yaml", source="value: ok\n"),
            RendererLimits(),
            status_fd=1,
        )
    finally:
        release.set()


@pytest.mark.asyncio
async def test_exchange_maps_connection_reset_to_nonzero_worker_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def nonzero_status(fd: int) -> int:
        del fd
        return _WORKER_EXIT_STATUS

    with pytest.raises(WorkerExit) as error:
        await _exchange_with_connection_reset(monkeypatch, nonzero_status)

    assert error.value.returncode == _WORKER_EXIT_STATUS


@pytest.mark.asyncio
async def test_exchange_maps_read_connection_reset_to_nonzero_worker_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def nonzero_status(fd: int) -> int:
        del fd
        return _WORKER_EXIT_STATUS

    with pytest.raises(WorkerExit) as error:
        await _exchange_with_connection_reset(
            monkeypatch,
            nonzero_status,
            failure_phase="read",
        )

    assert error.value.returncode == _WORKER_EXIT_STATUS


@pytest.mark.asyncio
async def test_exchange_preserves_connection_reset_for_zero_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def clean_status(fd: int) -> int:
        del fd
        return 0

    with pytest.raises(ConnectionResetError, match="worker input pipe reset"):
        await _exchange_with_connection_reset(monkeypatch, clean_status)


@pytest.mark.asyncio
async def test_exchange_missing_worker_status_remains_a_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def missing_status(fd: int) -> int:
        del fd
        raise ProcessGroupCleanupError("worker status pipe closed without a status")

    with pytest.raises(ProcessGroupCleanupError, match="without a status") as error:
        await _exchange_with_connection_reset(monkeypatch, missing_status)

    assert public_error_code(error.value, None, False) is ErrorCode.WORKER_CRASHED


class _FakeProcess:
    def __init__(self, *, pid: int = 123) -> None:
        self.returncode: int | None = None
        self.pid = pid
        self.waits = 0
        self.kills = 0

    def kill(self) -> None:
        self.kills += 1

    async def wait(self) -> int:
        self.waits += 1
        self.returncode = 0
        return 0


def _owner(
    *,
    pid: int = 123,
    presence_fd: int = -1,
    pidfd: int | None = None,
    keeper_pidfd: int | None = None,
) -> ProcessGroupSentinel:
    return ProcessGroupSentinel(
        pid,
        presence_fd,
        pidfd,
        keeper_pid=pid,
        keeper_pidfd=pidfd if keeper_pidfd is None else keeper_pidfd,
    )


def _production_open_pidfd() -> Callable[[int], int]:
    return cast(
        Callable[[int], int],
        getattr(group_module._open_pidfd, "__wrapped__", group_module._open_pidfd),
    )


def _production_pidfd_is_live() -> Callable[[int], bool]:
    return cast(
        Callable[[int], bool],
        getattr(group_module._pidfd_is_live, "__wrapped__", group_module._pidfd_is_live),
    )


def test_bind_and_kill_owned_group_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    keeper_fd, keeper_write_fd = os.pipe()
    process = _FakeProcess(pid=_SENTINEL_PID)
    monkeypatch.setattr(group_module, "_open_pidfd", _production_open_pidfd())
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: True)
    monkeypatch.setattr(group_module.os, "set_blocking", lambda fd, value: None)
    monkeypatch.setattr(group_module.os, "pidfd_open", lambda pid: read_fd, raising=False)
    owner = bind_process_group(cast(asyncio.subprocess.Process, process), read_fd)
    assert owner.sentinel_pid == _SENTINEL_PID
    assert owner.pidfd == read_fd
    assert owner.keeper_pid == -1
    assert owner.keeper_pidfd is None
    bind_keeper_process_group(owner, _KEEPER_PID, keeper_fd)

    signal_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda pidfd, sig: signal_calls.append((pidfd, sig)),
        raising=False,
    )
    kill_owned_process_group(owner)
    kill_owned_process_group(owner)
    assert signal_calls == [(keeper_fd, signal.SIGKILL), (read_fd, signal.SIGKILL)]
    owner.close()
    owner.close()
    assert owner.closed

    closed = _owner(pid=323, pidfd=_PIDFD)
    closed.closed = True
    with pytest.raises(ProcessGroupCleanupError):
        kill_owned_process_group(closed)

    monkeypatch.setattr(group_module.os, "pidfd_send_signal", None, raising=False)
    with pytest.raises(ProcessGroupCleanupError):
        kill_owned_process_group(_owner(pidfd=_PIDFD))
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda pidfd, sig: (_ for _ in ()).throw(PermissionError()),
        raising=False,
    )
    with pytest.raises(ProcessGroupCleanupError):
        kill_owned_process_group(_owner(pidfd=_PIDFD))
    os.close(keeper_write_fd)
    os.close(write_fd)


def test_linux_group_wait_uses_presence_without_numeric_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        monkeypatch.setattr(group_module.sys, "platform", "linux")

        def unexpected_probe(pgid: int, sig: int) -> None:
            del pgid, sig
            raise AssertionError("Linux cleanup must not inspect a numeric PGID")

        monkeypatch.setattr(group_module.os, "killpg", unexpected_probe)
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        try:
            owner = _owner(pid=_SENTINEL_PID, presence_fd=read_fd, pidfd=_PIDFD)
            assert await wait_process_group_gone(owner, timeout_seconds=0.1)
        finally:
            os.close(read_fd)

        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        owner = _owner(pid=_SENTINEL_PID, presence_fd=read_fd, pidfd=_PIDFD)
        owner.execution_namespace_inode = 55

        async def namespace_gone(inode: int, timeout_seconds: float) -> bool:
            del inode, timeout_seconds
            return True

        monkeypatch.setattr(group_module, "_wait_execution_namespace_gone", namespace_gone)
        try:
            assert await wait_process_group_gone(owner, timeout_seconds=0.1)
        finally:
            os.close(read_fd)

        read_fd, write_fd = os.pipe()
        try:
            owner = _owner(pid=_SENTINEL_PID, presence_fd=read_fd, pidfd=_PIDFD)
            assert not await wait_process_group_gone(owner, timeout_seconds=0)
        finally:
            os.close(read_fd)
            os.close(write_fd)

    asyncio.run(run())


def test_execution_namespace_membership_wait_uses_isolated_scanner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        (sys.executable, "-I", "-c", "raise SystemExit(0)"),
    )
    assert asyncio.run(group_module._wait_execution_namespace_gone(55, 0.1))
    assert not asyncio.run(group_module._wait_execution_namespace_gone(55, 0))

    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        (sys.executable, "-I", "-c", "raise SystemExit(11)"),
    )
    with pytest.raises(ProcessGroupCleanupError, match="membership"):
        asyncio.run(group_module._wait_execution_namespace_gone(55, 0.1))


def test_linux_group_cleanup_requires_pidfd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    with pytest.raises(ProcessGroupCleanupError, match="not pidfd-bound"):
        kill_owned_process_group(_owner())

    async def run() -> None:
        with pytest.raises(ProcessGroupCleanupError, match="not pidfd-bound"):
            await wait_process_group_gone(_owner(), timeout_seconds=0)

    asyncio.run(run())


def test_pidfd_liveness_and_presence_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    events = iter(([], [(1, 1)]))

    class Poll:
        def register(self, descriptor: int, mask: int) -> None:
            assert descriptor == _PIDFD
            assert (
                mask
                == group_module.select.POLLIN
                | group_module.select.POLLHUP
                | group_module.select.POLLERR
            )

        def poll(self, timeout: int) -> list[tuple[int, int]]:
            assert timeout == 0
            return next(events)

    monkeypatch.setattr(group_module, "_pidfd_is_live", _production_pidfd_is_live())
    monkeypatch.setattr(group_module.select, "poll", Poll)
    assert group_module._pidfd_is_live(_PIDFD)
    assert not group_module._pidfd_is_live(_PIDFD)

    read_fd, write_fd = os.pipe()
    try:
        assert not group_module._presence_closed_now(read_fd)
        os.write(write_fd, b"x")
        with pytest.raises(ProcessGroupCleanupError, match="carried data"):
            group_module._presence_closed_now(read_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)

    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    try:
        assert group_module._presence_closed_now(read_fd)
    finally:
        os.close(read_fd)

    with pytest.raises(ProcessGroupCleanupError, match="presence pipe failed"):
        group_module._presence_closed_now(-1)


def test_non_linux_group_cleanup_uses_presence_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    owner = _owner(presence_fd=read_fd, pidfd=None)
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(group_module.sys, "platform", "darwin")
    monkeypatch.setattr(
        group_module.os,
        "killpg",
        lambda pgid, signum: calls.append((pgid, signum)),
    )
    try:
        kill_owned_process_group(owner)
        assert calls == [(owner.sentinel_pid, signal.SIGKILL)]
    finally:
        owner.close()
        os.close(write_fd)


def test_sentinel_authorization_requires_one_byte(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(process_module.os, "write", lambda fd, data: 0)
    with pytest.raises(OSError, match="authorization write was incomplete"):
        process_module._authorize_sentinel(write_fd)
    os.close(read_fd)
    os.close(write_fd)


@pytest.mark.asyncio
async def test_startup_deadline_and_linux_anchor_gate_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = asyncio.get_running_loop()
    with pytest.raises(TimeoutError, match="exceeded"):
        process_module._require_startup_deadline(loop.time())

    monkeypatch.setattr(process_module.sys, "platform", "linux")
    with pytest.raises(OSError, match="anchors disappeared"):
        process_module._require_startup_anchors(_owner(pidfd=None))
    with pytest.raises(OSError, match="anchors disappeared"):
        process_module._require_startup_anchors(
            ProcessGroupSentinel(
                _SENTINEL_PID,
                -1,
                _PIDFD,
                keeper_pid=_KEEPER_PID,
                keeper_pidfd=None,
            )
        )

    liveness = iter((False, True, False))
    monkeypatch.setattr(process_module, "_pidfd_is_live", lambda fd: next(liveness))
    with pytest.raises(OSError, match="anchors disappeared"):
        process_module._require_startup_anchors(_owner(pidfd=_PIDFD, keeper_pidfd=_PIDFD + 1))
    with pytest.raises(OSError, match="anchors disappeared"):
        process_module._require_startup_anchors(_owner(pidfd=_PIDFD, keeper_pidfd=_PIDFD + 1))
    monkeypatch.setattr(process_module, "_pidfd_is_live", lambda fd: True)
    process_module._require_startup_anchors(_owner(pidfd=_PIDFD, keeper_pidfd=_PIDFD + 1))


@pytest.mark.asyncio
async def test_startup_anchor_gate_is_inert_off_linux(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(process_module.sys, "platform", "darwin")
    owner = _owner(pidfd=None)
    process_module._require_startup_anchors(owner)

    process_module._bind_and_verify_startup_anchors(
        owner,
        KeeperStartupReport(_KEEPER_PID, None),
        asyncio.get_running_loop().time() + 1,
    )

    assert owner.keeper_pid == _KEEPER_PID
    assert owner.keeper_pidfd is None
    assert owner.execution_namespace_inode is None


def test_pidfd_signal_api_lookup_fallback_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(group_module.os, "pidfd_send_signal", None, raising=False)
    monkeypatch.setattr(group_module.platform, "machine", lambda: "mips")
    with pytest.raises(ProcessGroupCleanupError, match="pidfd_send_signal"):
        group_module._send_pidfd_signal(_PIDFD)

    class FakeLibc:
        def __init__(self, result: int) -> None:
            self.result = result

        def syscall(self, *args: object) -> int:
            del args
            return self.result

    monkeypatch.setattr(group_module.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(
        group_module.ctypes,
        "CDLL",
        lambda *args, **kwargs: FakeLibc(0),
    )
    group_module._send_pidfd_signal(_PIDFD)

    monkeypatch.setattr(
        group_module.ctypes,
        "CDLL",
        lambda *args, **kwargs: FakeLibc(-1),
    )
    monkeypatch.setattr(group_module.ctypes, "get_errno", lambda: errno.EPERM)
    with pytest.raises(ProcessGroupCleanupError, match="could not be killed"):
        group_module._send_pidfd_signal(_PIDFD)

    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda pidfd, signum: (_ for _ in ()).throw(ProcessLookupError()),
        raising=False,
    )
    group_module._send_pidfd_signal(_PIDFD)


@pytest.mark.asyncio
async def test_startup_report_validates_keeper_pid_and_worker_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "darwin")
    deadline = asyncio.get_running_loop().time() + 1
    reader, writer = socket.socketpair()
    writer.sendall(struct.pack("!i", _KEEPER_PID) + b"W")
    writer.close()
    report = await read_keeper_report(reader, deadline)
    assert report == KeeperStartupReport(_KEEPER_PID, None)
    await read_worker_started(reader, deadline)
    reader.close()

    reader, writer = socket.socketpair()
    writer.sendall(struct.pack("!i", 1))
    writer.close()
    with pytest.raises(OSError, match="invalid keeper"):
        await read_keeper_report(reader, deadline)
    reader.close()

    reader, writer = socket.socketpair()
    writer.sendall(b"\0\0")
    writer.close()
    with pytest.raises(OSError, match="closed its startup report"):
        await read_keeper_report(reader, deadline)
    reader.close()

    reader, writer = socket.socketpair()
    writer.sendall(b"F")
    writer.close()
    with pytest.raises(OSError, match="did not start its worker"):
        await read_worker_started(reader, deadline)
    reader.close()

    reader, writer = socket.socketpair()
    writer.close()
    with pytest.raises(OSError, match="closed its startup report"):
        await read_worker_started(reader, deadline)
    reader.close()


@pytest.mark.asyncio
async def test_keeper_pidfd_binding_precedes_proc_identity_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    owner = _owner(pidfd=_PIDFD)
    deadline = asyncio.get_running_loop().time() + 1

    monkeypatch.setattr(process_module.sys, "platform", "linux")
    monkeypatch.setattr(
        process_module,
        "bind_keeper_process_group",
        lambda selected, pid, pidfd: events.append(f"bind:{selected is owner}:{pid}:{pidfd}"),
    )
    monkeypatch.setattr(
        process_module,
        "_require_startup_deadline",
        lambda selected: events.append(f"deadline:{selected}"),
    )
    monkeypatch.setattr(
        process_module,
        "_require_startup_anchors",
        lambda selected: events.append(f"anchors:{selected is owner}"),
    )
    monkeypatch.setattr(
        process_module,
        "verify_execution_namespace_init",
        lambda pid: events.append(f"verify:{pid}"),
    )
    monkeypatch.setattr(
        process_module,
        "execution_namespace_inode",
        lambda pid: events.append(f"inode:{pid}") or _PIDFD,
    )

    process_module._bind_and_verify_startup_anchors(
        owner,
        KeeperStartupReport(_KEEPER_PID, _PIDFD + 1),
        deadline,
    )

    assert events == [
        f"bind:True:{_KEEPER_PID}:{_PIDFD + 1}",
        f"deadline:{deadline}",
        "anchors:True",
        f"verify:{_KEEPER_PID}",
        f"inode:{_KEEPER_PID}",
        f"deadline:{deadline}",
        "anchors:True",
        f"deadline:{deadline}",
    ]


def test_keeper_loss_waits_for_namespace_descendants_without_group_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    owner = _owner(presence_fd=read_fd, pidfd=_PIDFD)
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: False)
    pgid_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        group_module.os,
        "killpg",
        lambda pgid, signum: pgid_calls.append((pgid, signum)),
    )
    try:
        kill_owned_process_group(owner)
        assert owner.namespace_owner_destroyed
        assert not asyncio.run(wait_process_group_gone(owner, timeout_seconds=0))
        assert pgid_calls == []
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_keeper_loss_with_presence_eof_marks_group_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    owner = _owner(presence_fd=read_fd, pidfd=_PIDFD)
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: False)

    def unexpected_group_probe(pgid: int, signum: int) -> None:
        del pgid, signum
        raise AssertionError("known-absent group must not be probed")

    monkeypatch.setattr(group_module.os, "killpg", unexpected_group_probe)
    try:
        kill_owned_process_group(owner)
        assert owner.namespace_owner_destroyed
        assert not owner.group_known_absent
        assert not owner.signal_sent
        assert asyncio.run(wait_process_group_gone(owner, timeout_seconds=0))
    finally:
        os.close(read_fd)


def test_wait_presence_rejects_data(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        read_fd, write_fd = os.pipe()
        task = asyncio.create_task(group_module._wait_presence_closed(read_fd, 1))
        await asyncio.sleep(0)
        os.write(write_fd, b"x")
        with pytest.raises(ProcessGroupCleanupError, match="carried data"):
            await task
        os.close(read_fd)
        os.close(write_fd)

    asyncio.run(run())


def test_wait_presence_accepts_asynchronous_eof() -> None:
    async def run() -> None:
        read_fd, write_fd = os.pipe()
        task = asyncio.create_task(group_module._wait_presence_closed(read_fd, 1))
        await asyncio.sleep(0)
        os.close(write_fd)
        assert await task
        os.close(read_fd)

    asyncio.run(run())


def test_wait_presence_maps_read_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        read_fd, write_fd = os.pipe()
        task = asyncio.create_task(group_module._wait_presence_closed(read_fd, 1))
        await asyncio.sleep(0)
        monkeypatch.setattr(
            group_module.os,
            "read",
            lambda fd, size: (_ for _ in ()).throw(OSError("read failed")),
        )
        os.write(write_fd, b"x")
        with pytest.raises(ProcessGroupCleanupError, match="pipe failed"):
            await task
        os.close(read_fd)
        os.close(write_fd)

    asyncio.run(run())


def test_wait_presence_ignores_duplicate_callback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        read_fd, write_fd = os.pipe()
        callback: object = None
        loop = asyncio.get_running_loop()

        def capture_reader(fd: int, readable: object) -> None:
            nonlocal callback
            del fd
            callback = readable

        async def finish_then_repeat(
            future: asyncio.Future[bool],
            timeout: float,
        ) -> bool:
            del timeout
            future.set_result(True)
            assert callable(callback)
            callback()
            return True

        monkeypatch.setattr(loop, "add_reader", capture_reader)
        monkeypatch.setattr(loop, "remove_reader", lambda fd: None)
        monkeypatch.setattr(group_module.asyncio, "wait_for", finish_then_repeat)
        assert await group_module._wait_presence_closed(read_fd, 1)
        os.close(read_fd)
        os.close(write_fd)

    asyncio.run(run())


def test_group_known_absent_skips_presence_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    owner = _owner(presence_fd=-1, pidfd=None)
    owner.group_known_absent = True
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    assert asyncio.run(wait_process_group_gone(owner, timeout_seconds=0))


def test_live_leader_uses_pidfd_kill_after_keeper_loss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    owner = _owner(
        presence_fd=read_fd,
        pidfd=_PIDFD,
        keeper_pidfd=_PIDFD + 1,
    )
    signal_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: fd == _PIDFD)
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda pidfd, signum: signal_calls.append((pidfd, signum)),
        raising=False,
    )
    monkeypatch.setattr(
        group_module.os,
        "killpg",
        lambda pgid, signum: (_ for _ in ()).throw(
            AssertionError("Linux cleanup must not use numeric PGID")
        ),
    )
    try:
        kill_owned_process_group(owner)
        assert signal_calls == [(_PIDFD, signal.SIGKILL)]
        assert owner.signal_sent
    finally:
        owner.close()
        os.close(write_fd)


def test_anchor_exit_race_never_falls_back_to_numeric_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    owner = _owner(
        presence_fd=read_fd,
        pidfd=_PIDFD,
        keeper_pidfd=_PIDFD + 1,
    )
    liveness = iter((True, True, False, False))
    signal_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: next(liveness))
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda pidfd, signum: signal_calls.append((pidfd, signum)),
        raising=False,
    )
    monkeypatch.setattr(
        group_module.os,
        "killpg",
        lambda pgid, signum: (_ for _ in ()).throw(
            AssertionError("anchor race must never touch a numeric PGID")
        ),
    )
    try:
        kill_owned_process_group(owner)
        assert signal_calls == [
            (_PIDFD + 1, signal.SIGKILL),
            (_PIDFD, signal.SIGKILL),
        ]
        assert owner.namespace_owner_destroyed
    finally:
        owner.close()
        os.close(write_fd)


def test_bind_failure_closes_presence_fd(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(
        group_module.os,
        "set_blocking",
        lambda fd, value: (_ for _ in ()).throw(OSError("set blocking failed")),
    )
    with pytest.raises(OSError, match="set blocking failed"):
        bind_process_group(cast(asyncio.subprocess.Process, _FakeProcess()), read_fd)
    with pytest.raises(OSError):
        os.fstat(read_fd)
    os.close(write_fd)


def test_non_linux_bind_uses_presence_only(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(group_module.sys, "platform", "darwin")
    monkeypatch.setattr(group_module.os, "set_blocking", lambda fd, value: None)

    owner = bind_process_group(
        cast(asyncio.subprocess.Process, _FakeProcess()),
        read_fd,
    )

    assert owner.pidfd is None
    owner.close()
    os.close(write_fd)


def test_bind_linux_without_pidfd_fails_and_closes_presence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(group_module, "_open_pidfd", _production_open_pidfd())
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module.os, "set_blocking", lambda fd, value: None)
    monkeypatch.delattr(group_module.os, "pidfd_open", raising=False)

    with pytest.raises(OSError) as error:
        bind_process_group(cast(asyncio.subprocess.Process, _FakeProcess()), read_fd)

    assert error.value.errno == errno.ENOTSUP
    with pytest.raises(OSError):
        os.fstat(read_fd)
    os.close(write_fd)


def test_bind_linux_pidfd_failure_closes_presence(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(group_module, "_open_pidfd", _production_open_pidfd())
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module.os, "set_blocking", lambda fd, value: None)
    monkeypatch.setattr(
        group_module.os,
        "pidfd_open",
        lambda pid: (_ for _ in ()).throw(PermissionError()),
        raising=False,
    )

    with pytest.raises(PermissionError):
        bind_process_group(cast(asyncio.subprocess.Process, _FakeProcess()), read_fd)

    with pytest.raises(OSError):
        os.fstat(read_fd)
    os.close(write_fd)


def test_bind_linux_keeper_requires_transferred_descriptor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module.os, "set_blocking", lambda fd, value: None)
    monkeypatch.setattr(group_module, "_open_pidfd", lambda pid: read_fd)
    owner = bind_process_group(cast(asyncio.subprocess.Process, _FakeProcess()), read_fd)
    with pytest.raises(ProcessGroupCleanupError, match="was not transferred"):
        bind_keeper_process_group(owner, _KEEPER_PID, None)
    owner.close()
    os.close(write_fd)


def test_bind_keeper_requires_leader_pidfd(monkeypatch: pytest.MonkeyPatch) -> None:
    owner = _owner(pidfd=None, keeper_pidfd=None)
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    with pytest.raises(ProcessGroupCleanupError, match="leader is not pidfd-bound"):
        bind_keeper_process_group(owner, _KEEPER_PID, None)


def test_bind_keeper_requires_live_outer_before_opening_keeper_pidfd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer_fd, outer_write = os.pipe()
    keeper_fd, keeper_write = os.pipe()
    owner = ProcessGroupSentinel(_SENTINEL_PID, -1, outer_fd)
    opened: list[int] = []
    signal_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: False)
    monkeypatch.setattr(
        group_module,
        "_open_pidfd",
        lambda pid: (
            opened.append(pid)
            or (_ for _ in ()).throw(
                AssertionError("a transferred keeper FD must never be reopened from its PID")
            )
        ),
    )
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda fd, signum: signal_calls.append((fd, signum)),
        raising=False,
    )

    with pytest.raises(OSError, match="outer.*disappeared before keeper binding"):
        bind_keeper_process_group(owner, _KEEPER_PID, keeper_fd)

    assert opened == []
    assert owner.keeper_pidfd is None
    kill_owned_process_group(owner)
    assert signal_calls == []
    owner.close()
    os.close(outer_write)
    os.close(keeper_write)


def test_bind_keeper_records_pidfd_after_leader_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer_fd, outer_write = os.pipe()
    keeper_fd, keeper_write = os.pipe()
    owner = _owner(pidfd=outer_fd, keeper_pidfd=None)
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: True)

    def fail_reopen(pid: int) -> int:
        del pid
        raise AssertionError("pid reopened")

    monkeypatch.setattr(group_module, "_open_pidfd", fail_reopen)
    bind_keeper_process_group(owner, _KEEPER_PID, keeper_fd)
    assert owner.keeper_pid == _KEEPER_PID
    assert owner.keeper_pidfd == keeper_fd

    signal_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda fd, signum: signal_calls.append((fd, signum)),
        raising=False,
    )
    kill_owned_process_group(owner)
    kill_owned_process_group(owner)
    assert signal_calls == [(keeper_fd, signal.SIGKILL), (outer_fd, signal.SIGKILL)]
    owner.close()
    os.close(outer_write)
    os.close(keeper_write)


@pytest.mark.asyncio
async def test_identity_failure_revokes_keeper_pidfd_before_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer_fd, outer_write = os.pipe()
    keeper_fd, keeper_write = os.pipe()
    owner = _owner(pidfd=outer_fd, keeper_pidfd=None)
    deadline = asyncio.get_running_loop().time() + 1
    signal_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(process_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_pidfd_is_live", lambda fd: True)
    monkeypatch.setattr(process_module, "_pidfd_is_live", lambda fd: True)
    monkeypatch.setattr(
        group_module.os,
        "pidfd_send_signal",
        lambda fd, signum: signal_calls.append((fd, signum)),
        raising=False,
    )
    monkeypatch.setattr(
        process_module,
        "verify_execution_namespace_init",
        lambda pid: (_ for _ in ()).throw(PermissionError("identity denied")),
    )

    with pytest.raises(PermissionError, match="identity denied"):
        process_module._bind_and_verify_startup_anchors(
            owner,
            KeeperStartupReport(_KEEPER_PID, keeper_fd),
            deadline,
        )

    assert owner.keeper_pidfd is None
    revoke_keeper_process_group(owner)
    with pytest.raises(OSError):
        os.fstat(keeper_fd)
    kill_owned_process_group(owner)
    assert signal_calls == [(outer_fd, signal.SIGKILL)]
    owner.close()
    os.close(outer_write)
    os.close(keeper_write)


def test_bind_keeper_non_linux_records_pid_without_descriptor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = _owner(pidfd=None, keeper_pidfd=None)
    monkeypatch.setattr(group_module.sys, "platform", "darwin")
    bind_keeper_process_group(owner, _KEEPER_PID, None)
    assert owner.keeper_pid == _KEEPER_PID
    assert owner.keeper_pidfd is None


@pytest.mark.asyncio
async def test_spawn_timeout_after_missing_keeper_kills_and_reaps_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class WaitingProcess:
        pid = _SENTINEL_PID
        returncode: int | None = None
        killed = False

        def kill(self) -> None:
            self.killed = True

        async def wait(self) -> int:
            if not self.killed:
                await asyncio.Event().wait()
            self.returncode = 0
            return 0

    waiting = WaitingProcess()

    async def spawn(*args: object, **kwargs: object) -> WaitingProcess:
        del args, kwargs
        return waiting

    async def missing_keeper(reader: socket.socket, deadline: float) -> KeeperStartupReport:
        del reader, deadline
        raise OSError("keeper report missing")

    monkeypatch.setattr(process_module.asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(group_module, "_open_pidfd", lambda pid: _PIDFD)
    monkeypatch.setattr(process_module, "read_keeper_report", missing_keeper)
    monkeypatch.setattr(process_module, "PROCESS_WAIT_SECONDS", 0.001)
    with pytest.raises(OSError, match="keeper report missing"):
        await process_module.spawn_owned_worker(
            (sys.executable, "-c", "pass"),
            {},
            None,
        )

    assert waiting.killed


@pytest.mark.asyncio
async def test_spawn_cleanup_failure_carries_pending_process_and_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class WaitingProcess:
        pid = _SENTINEL_PID
        returncode: int | None = None

        async def wait(self) -> int:
            await asyncio.Event().wait()
            return 0

    waiting = WaitingProcess()

    async def spawn(*args: object, **kwargs: object) -> WaitingProcess:
        del args, kwargs
        return waiting

    async def missing_keeper(reader: socket.socket, deadline: float) -> KeeperStartupReport:
        del reader, deadline
        raise OSError("keeper report missing")

    async def cleanup_failure(
        process: object,
        owner: ProcessGroupSentinel,
        **kwargs: object,
    ) -> None:
        del process, owner, kwargs
        raise ProcessGroupCleanupError("cleanup failed")

    monkeypatch.setattr(process_module.asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(group_module, "_open_pidfd", lambda pid: _PIDFD)
    monkeypatch.setattr(process_module, "read_keeper_report", missing_keeper)
    monkeypatch.setattr(process_module, "reap_process", cleanup_failure)
    with pytest.raises(process_module.SpawnCleanupError) as error:
        await process_module.spawn_owned_worker(
            (sys.executable, "-c", "pass"),
            {},
            None,
        )
    assert str(error.value.primary_error) == "keeper report missing"
    assert str(error.value.cleanup_error) == "cleanup failed"
    assert error.value.process is waiting
    assert error.value.owner is not None
    assert not error.value.owner.closed
    error.value.owner.close()


@pytest.mark.asyncio
async def test_spawn_cleanup_without_group_carries_process_for_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class WaitingProcess:
        pid = _SENTINEL_PID
        returncode: int | None = None

        async def wait(self) -> int:
            await asyncio.Event().wait()
            return 0

    async def spawn(*args: object, **kwargs: object) -> WaitingProcess:
        del args, kwargs
        return WaitingProcess()

    def fail_bind(process: object, presence_fd: int) -> None:
        del process
        os.close(presence_fd)
        raise OSError("bind failed")

    async def cleanup_failure(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise ProcessGroupCleanupError("wait failed")

    monkeypatch.setattr(process_module.asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(process_module, "bind_process_group", fail_bind)
    monkeypatch.setattr(process_module, "wait_process_reaped", cleanup_failure)
    with pytest.raises(process_module.SpawnCleanupError) as error:
        await process_module.spawn_owned_worker(
            (sys.executable, "-c", "pass"),
            {},
            None,
        )
    assert str(error.value.primary_error) == "bind failed"
    assert str(error.value.cleanup_error) == "wait failed"
    assert error.value.process is not None
    assert error.value.owner is None


def test_presence_wait_observes_eof_timeout_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(group_module.sys, "platform", "darwin")
    monkeypatch.setattr(
        group_module.os,
        "killpg",
        lambda pgid, sig: (_ for _ in ()).throw(ProcessLookupError()),
    )

    async def run() -> None:
        closed_read, closed_write = os.pipe()
        os.set_blocking(closed_read, False)
        owner = _owner(presence_fd=closed_read, pidfd=_PIDFD)
        os.close(closed_write)
        assert await wait_process_group_gone(owner, timeout_seconds=0.1)

        open_read, open_write = os.pipe()
        os.set_blocking(open_read, False)
        pending = _owner(presence_fd=open_read, pidfd=_PIDFD)
        assert not await wait_process_group_gone(pending, timeout_seconds=0.001)
        os.close(open_write)

        data_read, data_write = os.pipe()
        os.set_blocking(data_read, False)
        os.write(data_write, b"x")
        with pytest.raises(ProcessGroupCleanupError, match="carried data"):
            await wait_process_group_gone(
                _owner(presence_fd=data_read, pidfd=_PIDFD),
                timeout_seconds=0.1,
            )
        os.close(data_write)

        error_read, error_write = os.pipe()
        os.set_blocking(error_read, False)
        os.write(error_write, b"x")
        monkeypatch.setattr(
            group_module.os,
            "read",
            lambda fd, size: (_ for _ in ()).throw(OSError("presence failed")),
        )
        with pytest.raises(ProcessGroupCleanupError, match="presence pipe failed"):
            await wait_process_group_gone(
                _owner(presence_fd=error_read, pidfd=_PIDFD),
                timeout_seconds=0.1,
            )
        os.close(error_read)
        os.close(error_write)

    asyncio.run(run())


@pytest.mark.asyncio
async def test_worker_exit_pipe_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    os.write(write_fd, struct.pack("!i", _WORKER_EXIT_STATUS))
    assert await read_worker_exit(read_fd) == _WORKER_EXIT_STATUS
    os.close(read_fd)
    os.close(write_fd)

    read_fd, write_fd = os.pipe()
    pending = asyncio.create_task(read_worker_exit(read_fd))
    await asyncio.sleep(0)
    os.write(write_fd, b"ab")
    await asyncio.sleep(0.01)
    os.write(write_fd, b"cd")
    assert await pending == struct.unpack("!i", b"abcd")[0]
    os.close(read_fd)
    os.close(write_fd)

    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    with pytest.raises(ProcessGroupCleanupError, match="without a status"):
        await read_worker_exit(read_fd)
    os.close(read_fd)

    read_fd, write_fd = os.pipe()
    os.write(write_fd, b"abcde")
    with pytest.raises(ProcessGroupCleanupError, match="trailing"):
        await read_worker_exit(read_fd)
    os.close(read_fd)
    os.close(write_fd)

    read_fd, write_fd = os.pipe()
    os.write(write_fd, struct.pack("!i", 3))
    monkeypatch.setattr(
        process_module.os,
        "read",
        lambda fd, size: (_ for _ in ()).throw(OSError()),
    )
    with pytest.raises(ProcessGroupCleanupError, match="status pipe failed"):
        await read_worker_exit(read_fd)
    os.close(read_fd)
    os.close(write_fd)


@pytest.mark.asyncio
async def test_worker_exit_reader_ignores_callback_after_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    retry_read, retry_write = os.pipe()
    real_loop = asyncio.get_running_loop()
    registered = asyncio.Event()
    registered_readers: dict[int, Callable[[], None]] = {}
    first_callback: list[Callable[[], None]] = []

    class ReaderLoop:
        def create_future(self) -> asyncio.Future[int]:
            return real_loop.create_future()

        def add_reader(self, descriptor: int, callback: Callable[[], None]) -> None:
            if not first_callback:
                first_callback.append(callback)
                registered.set()
                return
            registered_readers[descriptor] = callback
            real_loop.add_reader(descriptor, callback)

        def remove_reader(self, descriptor: int) -> bool:
            if descriptor in registered_readers:
                registered_readers.pop(descriptor)
                return real_loop.remove_reader(descriptor)
            return True

    monkeypatch.setattr(
        process_module.asyncio,
        "get_running_loop",
        ReaderLoop,
    )
    try:
        pending = real_loop.create_task(read_worker_exit(read_fd))
        await registered.wait()
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending

        first_callback[0]()

        os.write(retry_write, struct.pack("!i", _WORKER_EXIT_STATUS))
        assert await read_worker_exit(retry_read) == _WORKER_EXIT_STATUS
    finally:
        os.close(read_fd)
        os.close(write_fd)
        os.close(retry_read)
        os.close(retry_write)


@pytest.mark.asyncio
async def test_process_settlement_and_reaping_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def group_gone(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = group_module.GROUP_WAIT_SECONDS,
    ) -> bool:
        del owner, timeout_seconds
        return True

    async def group_still_present(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = group_module.GROUP_WAIT_SECONDS,
    ) -> bool:
        del owner, timeout_seconds
        return False

    monkeypatch.setattr(group_module, "kill_owned_process_group", lambda owner: None)
    monkeypatch.setattr(group_module, "wait_process_group_gone", group_gone)
    process = _FakeProcess()
    done = asyncio.create_task(asyncio.sleep(0, result=1))
    await settle_exchange(cast(asyncio.subprocess.Process, process), _owner(), done, 0.1)
    assert process.waits == 1

    never = asyncio.create_task(asyncio.Event().wait())
    await settle_exchange(
        cast(asyncio.subprocess.Process, _FakeProcess()),
        _owner(),
        never,
        0.001,
    )
    assert never.cancelled()

    failed = asyncio.create_task(asyncio.sleep(0))
    await failed
    await settle_exchange(
        cast(asyncio.subprocess.Process, _FakeProcess()),
        _owner(),
        failed,
        0.1,
    )

    class ChildErrorProcess(_FakeProcess):
        async def wait(self) -> int:
            raise ChildProcessError

    await reap_process(cast(asyncio.subprocess.Process, ChildErrorProcess()), _owner())

    monkeypatch.setattr(group_module, "wait_process_group_gone", group_still_present)
    with pytest.raises(ProcessGroupCleanupError):
        await reap_process(cast(asyncio.subprocess.Process, _FakeProcess()), _owner())
    with pytest.raises(ProcessGroupCleanupError):
        await settle_exchange(
            cast(asyncio.subprocess.Process, _FakeProcess()),
            _owner(),
            asyncio.create_task(asyncio.sleep(0)),
            0.01,
        )


@pytest.mark.asyncio
async def test_kill_control_failure_still_reaps_and_checks_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failed_kill(owner: ProcessGroupSentinel) -> None:
        del owner
        raise ProcessGroupCleanupError("sentinel identity lost")

    async def group_gone(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = group_module.GROUP_WAIT_SECONDS,
    ) -> bool:
        del owner, timeout_seconds
        return True

    async def group_still_present(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = group_module.GROUP_WAIT_SECONDS,
    ) -> bool:
        del owner, timeout_seconds
        return False

    monkeypatch.setattr(group_module, "kill_owned_process_group", failed_kill)
    monkeypatch.setattr(group_module, "wait_process_group_gone", group_gone)
    process = _FakeProcess()
    owner = _owner()
    exchange = asyncio.create_task(asyncio.Event().wait())
    await settle_exchange(cast(asyncio.subprocess.Process, process), owner, exchange, 0.1)
    assert process.kills == 1
    assert process.waits == 1
    assert exchange.cancelled()
    assert owner.closed

    reaped = _FakeProcess()
    reaped_owner = _owner()
    await reap_process(cast(asyncio.subprocess.Process, reaped), reaped_owner)
    assert reaped.kills == 1
    assert reaped.waits == 1
    assert reaped_owner.closed

    stopped_owner = _owner()
    stopped = _FakeProcess()
    await reap_process(cast(asyncio.subprocess.Process, stopped), stopped_owner)
    assert stopped.kills == 1
    assert stopped.waits == 1
    assert stopped_owner.closed

    monkeypatch.setattr(group_module, "wait_process_group_gone", group_still_present)
    blocked = _FakeProcess()
    blocked_owner = _owner()
    with pytest.raises(ProcessGroupCleanupError, match="survived a failed cleanup"):
        await reap_process(cast(asyncio.subprocess.Process, blocked), blocked_owner)
    assert blocked.kills == 1
    assert blocked.waits == 1
    assert not blocked_owner.closed
    blocked_owner.close()

    settled = _FakeProcess()
    settled_exchange = asyncio.create_task(asyncio.Event().wait())
    settled_owner = _owner()
    with pytest.raises(ProcessGroupCleanupError, match="survived a failed cleanup"):
        await settle_exchange(
            cast(asyncio.subprocess.Process, settled),
            settled_owner,
            settled_exchange,
            0.01,
        )
    assert settled.kills == 1
    assert settled.waits == 1
    assert settled_exchange.cancelled()
    assert not settled_owner.closed
    settled_owner.close()


@pytest.mark.asyncio
async def test_wait_process_reaped_is_bounded_after_kill() -> None:
    class ChildErrorAfterTimeout:
        waits = 0

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            self.waits += 1
            if self.waits == 1:
                await asyncio.Event().wait()
            raise ChildProcessError

    child_error = ChildErrorAfterTimeout()
    await wait_process_reaped(cast(asyncio.subprocess.Process, child_error), 0.001)
    assert child_error.waits == _WAIT_CALL_COUNT

    class StillHanging:
        kills = 0

        def kill(self) -> None:
            self.kills += 1

        async def wait(self) -> int:
            await asyncio.Event().wait()
            return 0

    hanging = StillHanging()
    with pytest.raises(ProcessGroupCleanupError, match="could not be reaped"):
        await wait_process_reaped(cast(asyncio.subprocess.Process, hanging), 0.001)
    assert hanging.kills == 1


@pytest.mark.asyncio
async def test_startup_reader_handles_would_block_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "darwin")
    reader, writer = socket.socketpair()
    original_recvmsg = socket.socket.recvmsg
    calls = 0

    def recv_with_one_would_block(
        selected: socket.socket,
        size: int,
        ancillary_size: int = 0,
        flags: int = 0,
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise BlockingIOError
        return original_recvmsg(selected, size, ancillary_size, flags)

    monkeypatch.setattr(socket.socket, "recvmsg", recv_with_one_would_block)
    task = asyncio.create_task(read_keeper_report(reader, asyncio.get_running_loop().time() + 1))
    await asyncio.sleep(0)
    writer.sendall(struct.pack("!i", _KEEPER_PID))
    try:
        assert (await task).pid == _KEEPER_PID
    finally:
        reader.close()
        writer.close()
    assert calls >= _MIN_STARTUP_READ_CALLS


@pytest.mark.asyncio
async def test_startup_reader_reports_pipe_error_and_expired_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "darwin")
    reader, writer = socket.socketpair()
    monkeypatch.setattr(
        socket.socket,
        "recvmsg",
        lambda self, size, ancillary_size=0, flags=0: (_ for _ in ()).throw(
            OSError("startup read failed")
        ),
    )
    task = asyncio.create_task(read_keeper_report(reader, asyncio.get_running_loop().time() + 1))
    await asyncio.sleep(0)
    writer.sendall(b"x")
    with pytest.raises(OSError, match="startup read failed"):
        await task
    reader.close()
    writer.close()

    reader, writer = socket.socketpair()
    with pytest.raises(TimeoutError, match="startup exceeded its deadline"):
        await read_keeper_report(reader, asyncio.get_running_loop().time() - 1)
    reader.close()
    writer.close()


@pytest.mark.asyncio
async def test_startup_reader_ignores_duplicate_readable_callback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "darwin")
    reader, writer = socket.socketpair()
    writer.sendall(struct.pack("!i", _KEEPER_PID))
    loop = asyncio.get_running_loop()
    callbacks: list[Callable[[], None]] = []
    monkeypatch.setattr(loop, "add_reader", lambda fd, callback: callbacks.append(callback))
    monkeypatch.setattr(loop, "remove_reader", lambda fd: None)
    task = asyncio.create_task(read_keeper_report(reader, loop.time() + 1))
    await asyncio.sleep(0)
    callbacks[0]()
    callbacks[0]()
    assert (await task).pid == _KEEPER_PID
    reader.close()
    writer.close()


def test_compiled_template_is_opaque_and_not_serializable() -> None:
    source = "{{ secret }}"
    compiled = CompiledTemplate(
        source=source,
        digest=template_digest(source),
        ast_nodes=EXPECTED_AST_NODES,
    )
    assert compiled.digest == template_digest(source)
    assert compiled.ast_nodes == EXPECTED_AST_NODES
    assert "secret" not in repr(compiled)
    with pytest.raises(TypeError):
        pickle.dumps(compiled)
    with pytest.raises(TypeError):
        compiled.__getstate__()


def test_request_envelope_overflow_after_newline() -> None:
    limits = RendererLimits()
    body: dict[str, object] = {
        "version": 1,
        "operation": "x",
        "limits": limits.as_dict(),
        "payload": {"s": ""},
    }
    base = json_bytes(body, limit=MAX_REQUEST_BYTES)
    body["payload"] = {"s": "x" * (MAX_REQUEST_BYTES - len(base))}
    payload = cast(dict[str, object], body["payload"])
    with pytest.raises(RendererError) as error:
        encode_request("x", payload, limits)
    assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED


def test_libc_constructor_is_exercised(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = object()
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sandbox.ctypes, "CDLL", lambda name, use_errno: fake)
    assert sandbox._libc() is fake
