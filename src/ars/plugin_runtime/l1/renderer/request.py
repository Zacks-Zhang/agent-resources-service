from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import BinaryIO, Protocol

from .errors import ErrorCode, RendererError
from .json_stream import iter_json_bytes, validate_json_bytes
from .limits import RendererLimits

REQUEST_VERSION = 2
MAX_HEADER_BYTES = 16 * 1024
MAX_CHUNK_BYTES = 8 * 1024
MAX_PART_LINE_BYTES = 32
END_MARKER = b"Z\n"


class AsyncByteWriter(Protocol):
    def write(self, data: bytes, /) -> None: ...

    async def drain(self) -> None: ...

    def close(self) -> None: ...


@dataclass(slots=True)
class RendererRequest:
    operation: str
    source: str | bytes | None = None
    input_value: object = None
    digest: str | None = None


def measure_utf8_text(value: str, *, limit: int) -> int:
    if len(value) > limit:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    total = 0
    for start in range(0, len(value), MAX_CHUNK_BYTES):
        try:
            total += len(value[start : start + MAX_CHUNK_BYTES].encode("utf-8"))
        except UnicodeEncodeError as error:
            raise RendererError(ErrorCode.INVALID_CONFIG) from error
        if total > limit:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    return total


def normalize_yaml_source(source: str | bytes, limits: RendererLimits) -> str | bytes:
    if isinstance(source, bytes):
        if len(source) > limits.yaml_bytes:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        return source
    if isinstance(source, str):
        measure_utf8_text(source, limit=limits.yaml_bytes)
        return source
    raise RendererError(ErrorCode.INVALID_CONFIG)


def validate_template_source(source: object, limits: RendererLimits) -> None:
    if not isinstance(source, str):
        raise RendererError(ErrorCode.INVALID_CONFIG)
    measure_utf8_text(source, limit=limits.template_bytes)


def _header(request: RendererRequest, limits: RendererLimits) -> bytes:
    value: dict[str, object] = {
        "version": REQUEST_VERSION,
        "operation": request.operation,
        "limits": limits.as_dict(),
    }
    if request.digest is not None:
        value["digest"] = request.digest
    encoded = json.dumps(value, allow_nan=False, separators=(",", ":")).encode() + b"\n"
    if len(encoded) > MAX_HEADER_BYTES:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    return encoded


def _bytes_chunks(
    source: bytes,
    limit: int,
):
    if len(source) > limit:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    if not source:
        yield b""
        return
    view = memoryview(source)
    for start in range(0, len(source), MAX_CHUNK_BYTES):
        yield bytes(view[start : start + MAX_CHUNK_BYTES])


def _text_chunks(
    source: str,
    limit: int,
):
    if len(source) > limit:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    if not source:
        yield b""
        return
    total = 0
    wire = bytearray()
    for character in source:
        try:
            encoded = character.encode("utf-8")
        except UnicodeEncodeError as error:
            raise RendererError(ErrorCode.INVALID_CONFIG) from error
        total += len(encoded)
        if total > limit:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        if len(wire) + len(encoded) > MAX_CHUNK_BYTES:
            yield bytes(wire)
            wire.clear()
        wire.extend(encoded)
    yield bytes(wire)


def _source_chunks(
    source: str | bytes,
    limit: int,
):
    if type(source) is bytes:
        yield from _bytes_chunks(source, limit)
        return
    if type(source) is not str:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    yield from _text_chunks(source, limit)


async def _write_parts(
    stream: AsyncByteWriter,
    part: bytes,
    chunks,
) -> None:
    pending = bytearray()
    wrote_part = False

    async def flush() -> None:
        nonlocal wrote_part
        if len(pending) > MAX_CHUNK_BYTES or (not pending and part != b"S"):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        stream.write(part + b" " + str(len(pending)).encode() + b"\n" + pending)
        wrote_part = True
        pending.clear()
        await stream.drain()
        await asyncio.sleep(0)

    for chunk in chunks:
        if len(chunk) > MAX_CHUNK_BYTES:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        if not chunk:
            if part != b"S" or pending:
                raise RendererError(ErrorCode.INVALID_CONFIG)
            await flush()
            continue
        if len(pending) + len(chunk) > MAX_CHUNK_BYTES:
            await flush()
        pending.extend(chunk)
        await asyncio.sleep(0)
    if pending or not wrote_part:
        await flush()


async def write_request(
    stream: AsyncByteWriter,
    request: RendererRequest,
    limits: RendererLimits,
) -> None:
    stream.write(_header(request, limits))
    if request.source is not None:
        source_limit = (
            limits.yaml_bytes if request.operation == "parse_yaml" else limits.template_bytes
        )
        await _write_parts(
            stream,
            b"S",
            _source_chunks(request.source, source_limit),
        )
    if request.operation == "render":
        await _write_parts(
            stream,
            b"I",
            iter_json_bytes(
                request.input_value,
                limit=limits.input_bytes,
                depth=limits.input_depth,
            ),
        )
    stream.write(END_MARKER)
    await stream.drain()
    stream.close()


def _readline(stream: BinaryIO, limit: int) -> bytes:
    line = stream.readline(limit + 1)
    if not line.endswith(b"\n") or len(line) > limit:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    return line


def _decode_header(line: bytes) -> tuple[str, RendererLimits, str | None]:
    try:
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError
        operation = value["operation"]
        if value["version"] != REQUEST_VERSION or not isinstance(operation, str):
            raise ValueError
        allowed = {"version", "operation", "limits"} | ({"digest"} if "digest" in value else set())
        if set(value) != allowed:
            raise ValueError
        limits = RendererLimits.from_dict(value["limits"])
        digest = value.get("digest")
        if digest is not None and not isinstance(digest, str):
            raise ValueError
        if operation != "render" and "digest" in value:
            raise ValueError
    except (KeyError, TypeError, ValueError, RendererError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    return operation, limits, digest


def _part_line(line: bytes) -> tuple[bytes, int]:
    try:
        part, size_text = line[:-1].split(b" ", 1)
        size = int(size_text)
    except (ValueError, TypeError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    if part not in {b"S", b"I"} or not 0 <= size <= MAX_CHUNK_BYTES:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    if part == b"I" and size == 0:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    return part, size


@dataclass(slots=True)
class _PayloadParts:
    source: bytearray
    input_data: bytearray
    seen: list[bytes]


def _read_parts(
    stream: BinaryIO,
    operation: str,
    limits: RendererLimits,
) -> _PayloadParts:
    parts = _PayloadParts(bytearray(), bytearray(), [])
    while True:
        line = _readline(stream, MAX_PART_LINE_BYTES)
        if line == END_MARKER:
            break
        part, size = _part_line(line)
        _validate_part_order(parts.seen, part)
        if part == b"S":
            limit = limits.yaml_bytes if operation == "parse_yaml" else limits.template_bytes
            target = parts.source
        else:
            limit = limits.input_bytes
            target = parts.input_data
        if len(target) + size > limit:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        chunk = stream.read(size)
        if len(chunk) != size:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        target.extend(chunk)
        parts.seen.append(part)
    return parts


def _validate_part_order(seen: list[bytes], part: bytes) -> None:
    if not seen and part != b"S":
        raise RendererError(ErrorCode.INVALID_CONFIG)
    if seen and seen[-1] != part and (seen[-1] != b"S" or part != b"I"):
        raise RendererError(ErrorCode.INVALID_CONFIG)


def _validate_parts(operation: str, seen: list[bytes]) -> None:
    if operation not in {"parse_yaml", "compile", "render"}:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    parts = list(dict.fromkeys(seen))
    if not parts or parts[0] != b"S":
        raise RendererError(ErrorCode.INVALID_CONFIG)
    if operation == "render" and parts != [b"S", b"I"]:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    if operation != "render" and parts != [b"S"]:
        raise RendererError(ErrorCode.INVALID_CONFIG)


def _decode_source(source: bytearray) -> str:
    try:
        return bytes(source).decode("utf-8")
    except UnicodeDecodeError as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error


def _decode_input(input_data: bytearray, limits: RendererLimits) -> object:
    try:
        input_text = bytes(input_data).decode("utf-8")
        input_value = json.loads(
            input_text,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
        )
    except (
        UnicodeError,
        ValueError,
        json.JSONDecodeError,
        RecursionError,
        OverflowError,
    ) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    validate_json_bytes(
        input_value,
        limit=limits.input_bytes,
        depth=limits.input_depth,
    )
    return input_value


def read_request(
    stream: BinaryIO,
) -> tuple[RendererRequest, RendererLimits]:
    operation, limits, digest = _decode_header(_readline(stream, MAX_HEADER_BYTES))
    payload = _read_parts(stream, operation, limits)
    _validate_parts(operation, payload.seen)
    source_text = _decode_source(payload.source)
    input_value = _decode_input(payload.input_data, limits) if operation == "render" else None
    return (
        RendererRequest(
            operation=operation,
            source=source_text,
            input_value=input_value,
            digest=digest,
        ),
        limits,
    )
