from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .errors import ErrorCode, RendererError
from .protocol import decode_frame

READ_SIZE = 8192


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
