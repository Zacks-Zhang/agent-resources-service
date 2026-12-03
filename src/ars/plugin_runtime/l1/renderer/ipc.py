from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .errors import ErrorCode, RendererError
from .limits import RendererLimits
from .process import read_worker_exit
from .protocol import decode_frame
from .request import RendererRequest, write_request

READ_SIZE = 8192
_Completion = asyncio.Future[object] | asyncio.Task[int]


class IpcOverrun(Exception):
    pass


class OutputOverrun(Exception):
    pass


class ProtocolFailure(Exception):
    pass


class WorkerExit(Exception):
    def __init__(self, returncode: int) -> None:
        self.returncode = returncode


@dataclass(slots=True)
class _ResponseState:
    output: list[str] = field(default_factory=list)
    result: object = field(default_factory=object)
    output_bytes: int = 0
    started: bool = False
    finished: bool = False


def _error_event(frame: dict[str, object]) -> None:
    allowed = {"event", "code"} | ({"cause"} if "cause" in frame else set())
    if set(frame) != allowed or not isinstance(frame["code"], str):
        raise ProtocolFailure
    cause = frame.get("cause")
    if cause is not None and cause not in {"cpu", "memory_exhausted"}:
        raise ProtocolFailure
    try:
        raise RendererError(ErrorCode(frame["code"]))
    except ValueError as error:
        raise ProtocolFailure from error


def _result_event(frame: dict[str, object], state: _ResponseState) -> None:
    if set(frame) != {"event", "value"} or state.output or state.started:
        raise ProtocolFailure
    state.result = frame["value"]
    state.finished = True


def _chunk_event(frame: dict[str, object], state: _ResponseState, output_limit: int) -> None:
    if set(frame) != {"event", "data"} or not state.started:
        raise ProtocolFailure
    chunk = frame["data"]
    if not isinstance(chunk, str):
        raise ProtocolFailure
    state.output_bytes += len(chunk.encode("utf-8"))
    if state.output_bytes > output_limit:
        raise OutputOverrun
    state.output.append(chunk)


def _consume_frame(frame: dict[str, object], state: _ResponseState, output_limit: int) -> None:
    event = frame.get("event")
    if event == "error":
        _error_event(frame)
    elif event == "result":
        _result_event(frame, state)
    elif event == "start" and set(frame) == {"event"} and not state.started:
        state.started = True
    elif event == "chunk":
        _chunk_event(frame, state, output_limit)
    elif event == "end" and set(frame) == {"event"} and state.started:
        state.finished = True
    else:
        raise ProtocolFailure


async def read_response(
    stream: asyncio.StreamReader,
    *,
    ipc_limit: int,
    output_limit: int,
) -> object:
    total = 0
    buffer = bytearray()
    scan_from = 0
    state = _ResponseState()
    while data := await stream.read(READ_SIZE):
        total += len(data)
        if total > ipc_limit:
            raise IpcOverrun
        buffer.extend(data)
        while (newline := buffer.find(b"\n", scan_from)) >= 0:
            line = bytes(buffer[:newline])
            del buffer[: newline + 1]
            scan_from = 0
            if state.finished:
                raise ProtocolFailure
            try:
                frame = decode_frame(line)
            except ValueError as error:
                raise ProtocolFailure from error
            _consume_frame(frame, state, output_limit)
        scan_from = len(buffer)
    if buffer or not state.finished:
        raise ProtocolFailure
    return "".join(state.output) if state.started else state.result


async def drain_stderr(stream: asyncio.StreamReader) -> None:
    while await stream.read(READ_SIZE):
        pass


async def _wait_for_first_completion(
    *tasks: _Completion,
) -> set[_Completion]:
    complete = asyncio.Event()

    def notify(_: _Completion) -> None:
        complete.set()

    for task in tasks:
        task.add_done_callback(notify)
    try:
        await complete.wait()
        return {task for task in tasks if task.done()}
    finally:
        for task in tasks:
            task.remove_done_callback(notify)


async def _await_exchange(
    writer: asyncio.Task[object],
    stdout: asyncio.Task[object],
    worker_exit: asyncio.Task[int],
    stderr: asyncio.Task[object],
) -> object:
    pending: set[_Completion] = {writer, stdout, worker_exit}
    result: object = None
    while True:
        done = await _wait_for_first_completion(*pending)
        pending.difference_update(done)
        if writer in done:
            await writer
        if stdout in done:
            result = await stdout
            returncode = await worker_exit
            if returncode != 0:
                raise WorkerExit(returncode)
            await stderr
            return result
        if worker_exit in done:
            returncode = await worker_exit
            if returncode != 0:
                raise WorkerExit(returncode)


async def exchange_worker(
    process: asyncio.subprocess.Process,
    request: RendererRequest,
    limits: RendererLimits,
    status_fd: int | None = None,
) -> object:
    tasks: list[asyncio.Task[object]] = []
    try:
        if process.stdin is None or process.stdout is None or process.stderr is None:
            raise RendererError(ErrorCode.WORKER_CRASHED)
        writer = asyncio.create_task(write_request(process.stdin, request, limits))
        tasks.append(writer)
        stdout = asyncio.create_task(
            read_response(
                process.stdout,
                ipc_limit=limits.ipc_bytes,
                output_limit=limits.output_bytes,
            )
        )
        tasks.append(stdout)
        stderr = asyncio.create_task(drain_stderr(process.stderr))
        tasks.append(stderr)
        if status_fd is None:
            worker_exit = asyncio.create_task(wait_process_status(process))
        else:
            worker_exit = asyncio.create_task(read_worker_exit(status_fd))
        tasks.append(worker_exit)
        try:
            return await _await_exchange(writer, stdout, worker_exit, stderr)
        except (ProtocolFailure, OSError):
            returncode = await worker_exit
            if returncode != 0:
                raise WorkerExit(returncode) from None
            raise
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def wait_process_status(process: asyncio.subprocess.Process) -> int:
    await process.wait()
    return 0 if process.returncode is None else process.returncode
