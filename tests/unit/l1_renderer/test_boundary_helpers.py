from __future__ import annotations

import asyncio
import json
import pickle
import signal
from typing import cast

import pytest

from ars.plugin_runtime.l1.renderer import ipc as ipc_module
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
    kill_process_group,
    process_group_exists,
    reap_process,
    settle_exchange,
)
from ars.plugin_runtime.l1.renderer.protocol import MAX_REQUEST_BYTES, encode_request, json_bytes

EXPECTED_AST_NODES = 3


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
    def __init__(self, *, returncode: int | None = None, pid: int = 123) -> None:
        self.returncode = returncode
        self.pid = pid
        self.waits = 0

    async def wait(self) -> int:
        self.waits += 1
        self.returncode = 0
        return 0


def test_kill_and_reap_handle_finished_missing_and_permission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.os.killpg",
        lambda pid, signum: calls.append((pid, signum)),
    )
    finished = _FakeProcess(returncode=0)
    kill_process_group(cast(asyncio.subprocess.Process, finished))
    assert calls == [(123, signal.SIGKILL)]

    running = _FakeProcess()
    kill_process_group(cast(asyncio.subprocess.Process, running))
    assert calls == [(123, signal.SIGKILL), (123, signal.SIGKILL)]
    for error in (ProcessLookupError(), PermissionError()):
        monkeypatch.setattr(
            "ars.plugin_runtime.l1.renderer.process.os.killpg",
            lambda pid, signum, error=error: (_ for _ in ()).throw(error),
        )
        kill_process_group(cast(asyncio.subprocess.Process, _FakeProcess()))

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.os.killpg",
        lambda pid, signum: None,
    )
    assert process_group_exists(123)
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.os.killpg",
        lambda pid, signum: (_ for _ in ()).throw(ProcessLookupError()),
    )
    assert not process_group_exists(123)
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.os.killpg",
        lambda pid, signum: (_ for _ in ()).throw(PermissionError()),
    )
    assert process_group_exists(123)


@pytest.mark.asyncio
async def test_process_settlement_and_reaping_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.os.killpg",
        lambda pgid, sig: None,
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.process_group_exists",
        lambda pgid: False,
    )
    process = _FakeProcess()
    done = asyncio.create_task(asyncio.sleep(0, result=1))
    await settle_exchange(cast(asyncio.subprocess.Process, process), done, 0.1)
    assert process.waits == 1

    never = asyncio.create_task(asyncio.Event().wait())
    await settle_exchange(
        cast(asyncio.subprocess.Process, _FakeProcess()),
        never,
        0.001,
    )
    assert never.cancelled()

    failed = asyncio.create_task(asyncio.sleep(0))
    await failed
    await settle_exchange(
        cast(asyncio.subprocess.Process, _FakeProcess()),
        failed,
        0.1,
    )

    class ChildErrorProcess(_FakeProcess):
        async def wait(self) -> int:
            raise ChildProcessError

    await reap_process(cast(asyncio.subprocess.Process, ChildErrorProcess()))

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.process.process_group_exists",
        lambda pgid: True,
    )
    with pytest.raises(ProcessGroupCleanupError):
        await reap_process(cast(asyncio.subprocess.Process, _FakeProcess()))
    with pytest.raises(ProcessGroupCleanupError):
        await settle_exchange(
            cast(asyncio.subprocess.Process, _FakeProcess()),
            asyncio.create_task(asyncio.sleep(0)),
            0.01,
        )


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
