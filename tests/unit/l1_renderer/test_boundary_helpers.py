from __future__ import annotations

import asyncio
import json
import os
import pickle
import signal
import struct
from typing import cast

import pytest

from ars.plugin_runtime.l1.renderer import ipc as ipc_module
from ars.plugin_runtime.l1.renderer import process as process_module
from ars.plugin_runtime.l1.renderer import sandbox
from ars.plugin_runtime.l1.renderer.errors import ErrorCode, RendererError
from ars.plugin_runtime.l1.renderer.ipc import (
    IpcOverrun,
    OutputOverrun,
    ProtocolFailure,
    drain_stderr,
    read_response,
)
from ars.plugin_runtime.l1.renderer.limits import RendererLimits
from ars.plugin_runtime.l1.renderer.models import CompiledTemplate, template_digest
from ars.plugin_runtime.l1.renderer.process import (
    ProcessGroupCleanupError,
    ProcessGroupSentinel,
    bind_process_group,
    kill_owned_process_group,
    read_worker_exit,
    reap_process,
    settle_exchange,
    wait_process_group_gone,
)
from ars.plugin_runtime.l1.renderer.protocol import MAX_REQUEST_BYTES, encode_request, json_bytes

EXPECTED_AST_NODES = 3
_SENTINEL_PID = 321
_PIDFD = 77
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
) -> ProcessGroupSentinel:
    return ProcessGroupSentinel(pid, presence_fd, pidfd)


def test_sentinel_liveness_uses_pidfd_or_presence_pipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poll_results: list[list[tuple[int, int]]] = [[], [(1, 1)]]

    class Poll:
        def register(self, descriptor: int, mask: int) -> None:
            self.descriptor = descriptor
            self.mask = mask

        def poll(self, timeout: int) -> list[tuple[int, int]]:
            del timeout
            return poll_results.pop(0)

    monkeypatch.setattr(process_module.select, "poll", Poll)
    with_pidfd = _owner(pidfd=77)
    assert with_pidfd.sentinel_is_live()
    assert not with_pidfd.sentinel_is_live()

    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(read_fd, False)
        without_pidfd = _owner(presence_fd=read_fd)
        monkeypatch.setattr(process_module.os, "kill", lambda pid, sig: None)
        assert without_pidfd.sentinel_is_live()
        os.close(write_fd)
        write_fd = -1
        assert not without_pidfd.sentinel_is_live()
    finally:
        if write_fd >= 0:
            os.close(write_fd)
        os.close(read_fd)


def test_sentinel_liveness_rejects_missing_pid_and_handles_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, False)
    owner = _owner(presence_fd=read_fd)
    monkeypatch.setattr(
        process_module.os,
        "kill",
        lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()),
    )
    assert not owner.sentinel_is_live()
    owner.close()
    owner.close()
    assert owner.closed
    os.close(write_fd)

    broken_read, broken_write = os.pipe()
    os.set_blocking(broken_read, False)
    broken = _owner(presence_fd=broken_read)
    monkeypatch.setattr(
        process_module.os,
        "read",
        lambda fd, size: (_ for _ in ()).throw(OSError("presence broken")),
    )
    with pytest.raises(ProcessGroupCleanupError, match="presence pipe failed"):
        broken.sentinel_is_live()
    os.close(broken_read)
    os.close(broken_write)


def test_bind_and_kill_owned_group_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    process = _FakeProcess(pid=_SENTINEL_PID)
    monkeypatch.setattr(process_module.os, "set_blocking", lambda fd, value: None)
    monkeypatch.setattr(process_module.os, "pidfd_open", lambda pid: _PIDFD, raising=False)
    monkeypatch.setattr(process_module.os, "close", lambda fd: None)
    owner = bind_process_group(cast(asyncio.subprocess.Process, process), read_fd)
    assert owner.sentinel_pid == _SENTINEL_PID
    assert owner.pidfd == _PIDFD

    kill_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(ProcessGroupSentinel, "sentinel_is_live", lambda self: True)
    monkeypatch.setattr(
        process_module.os,
        "killpg",
        lambda pgid, sig: kill_calls.append((pgid, sig)),
    )
    kill_owned_process_group(owner)
    kill_owned_process_group(owner)
    assert kill_calls == [(_SENTINEL_PID, signal.SIGKILL)]

    stopped = _owner(pid=322)
    monkeypatch.setattr(ProcessGroupSentinel, "sentinel_is_live", lambda self: False)
    with pytest.raises(ProcessGroupCleanupError):
        kill_owned_process_group(stopped)

    monkeypatch.setattr(ProcessGroupSentinel, "sentinel_is_live", lambda self: True)
    monkeypatch.setattr(
        process_module.os,
        "killpg",
        lambda pgid, sig: (_ for _ in ()).throw(PermissionError()),
    )
    with pytest.raises(ProcessGroupCleanupError):
        kill_owned_process_group(_owner())
    os.close(write_fd)


def test_bind_failure_closes_presence_fd(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(
        process_module.os,
        "set_blocking",
        lambda fd, value: (_ for _ in ()).throw(OSError("set blocking failed")),
    )
    with pytest.raises(OSError, match="set blocking failed"):
        bind_process_group(cast(asyncio.subprocess.Process, _FakeProcess()), read_fd)
    with pytest.raises(OSError):
        os.fstat(read_fd)
    os.close(write_fd)


def test_presence_wait_observes_eof_timeout_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        closed_read, closed_write = os.pipe()
        os.set_blocking(closed_read, False)
        owner = _owner(presence_fd=closed_read)
        os.close(closed_write)
        assert await wait_process_group_gone(owner, timeout_seconds=0.1)

        open_read, open_write = os.pipe()
        os.set_blocking(open_read, False)
        pending = _owner(presence_fd=open_read)
        assert not await wait_process_group_gone(pending, timeout_seconds=0.001)
        os.close(open_write)

        data_read, data_write = os.pipe()
        os.set_blocking(data_read, False)
        os.write(data_write, b"x")
        with pytest.raises(ProcessGroupCleanupError, match="carried data"):
            await wait_process_group_gone(_owner(presence_fd=data_read), timeout_seconds=0.1)
        os.close(data_write)

        error_read, error_write = os.pipe()
        os.set_blocking(error_read, False)
        os.write(error_write, b"x")
        monkeypatch.setattr(
            process_module.os,
            "read",
            lambda fd, size: (_ for _ in ()).throw(OSError("presence failed")),
        )
        with pytest.raises(ProcessGroupCleanupError, match="presence pipe failed"):
            await wait_process_group_gone(_owner(presence_fd=error_read), timeout_seconds=0.1)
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
async def test_process_settlement_and_reaping_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def group_gone(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = process_module.GROUP_WAIT_SECONDS,
    ) -> bool:
        del owner, timeout_seconds
        return True

    async def group_still_present(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = process_module.GROUP_WAIT_SECONDS,
    ) -> bool:
        del owner, timeout_seconds
        return False

    monkeypatch.setattr(process_module, "kill_owned_process_group", lambda owner: None)
    monkeypatch.setattr(process_module, "wait_process_group_gone", group_gone)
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

    monkeypatch.setattr(process_module, "wait_process_group_gone", group_still_present)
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
async def test_kill_owner_liveness_failure_still_reaps_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failed_kill(owner: ProcessGroupSentinel) -> None:
        del owner
        raise ProcessGroupCleanupError("sentinel identity lost")

    monkeypatch.setattr(process_module, "kill_owned_process_group", failed_kill)
    monkeypatch.setattr(ProcessGroupSentinel, "sentinel_is_live", lambda self: True)
    process = _FakeProcess()
    owner = _owner()
    exchange = asyncio.create_task(asyncio.Event().wait())
    with pytest.raises(ProcessGroupCleanupError, match="identity lost"):
        await settle_exchange(cast(asyncio.subprocess.Process, process), owner, exchange, 0.1)
    assert process.kills == 1
    assert process.waits == 1
    assert exchange.cancelled()
    assert owner.closed

    reaped = _FakeProcess()
    reaped_owner = _owner()
    with pytest.raises(ProcessGroupCleanupError, match="identity lost"):
        await reap_process(cast(asyncio.subprocess.Process, reaped), reaped_owner)
    assert reaped.kills == 1
    assert reaped.waits == 1
    assert reaped_owner.closed

    stopped_owner = _owner()
    monkeypatch.setattr(ProcessGroupSentinel, "sentinel_is_live", lambda self: False)
    with pytest.raises(ProcessGroupCleanupError, match="identity lost"):
        await reap_process(cast(asyncio.subprocess.Process, _FakeProcess()), stopped_owner)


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
