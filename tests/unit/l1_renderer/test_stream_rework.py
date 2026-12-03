from __future__ import annotations

import asyncio
import io
import json
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer.json_stream import (
    iter_json_bytes,
    validate_json_bytes,
    validate_json_shape,
)
from ars.plugin_runtime.l1.renderer.request import (
    MAX_HEADER_BYTES,
    RendererRequest,
    _decode_header,
    _part_line,
    _write_parts,
    measure_utf8_text,
    read_request,
    write_request,
)


class _Writer:
    def __init__(self) -> None:
        self.data = io.BytesIO()

    def write(self, data: bytes, /) -> None:
        self.data.write(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


def _stream(request: RendererRequest, limits: RendererLimits | None = None) -> io.BytesIO:
    writer = _Writer()
    asyncio.run(write_request(writer, request, limits or RendererLimits()))
    writer.data.seek(0)
    return writer.data


def test_stream_encoder_covers_all_json_scalars_and_containers() -> None:
    value = {
        "null": None,
        "true": True,
        "false": False,
        "integer": 42,
        "float": 1.5,
        "text": "a\n\u00e9",
        "list": [1, "two"],
        "_key": "allowed in JSON",
    }
    encoded = b"".join(iter_json_bytes(value, limit=1024, depth=32))
    assert json.loads(encoded) == value
    assert validate_json_bytes(value, limit=1024, depth=32) == len(encoded)


@pytest.mark.parametrize(
    "value",
    [
        (1, 2),
        {1: "key"},
        float("nan"),
        float("inf"),
        object(),
    ],
)
def test_stream_encoder_rejects_non_json_values(value: object) -> None:
    with pytest.raises(RendererError) as error:
        list(iter_json_bytes(value, limit=1024, depth=32))
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_stream_encoder_rejects_cycle_depth_size_and_surrogate() -> None:
    cyclic: list[object] = []
    cyclic.append(cyclic)
    cases = [
        (cyclic, ErrorCode.INVALID_CONFIG, 1024, 32),
        ([[1]], ErrorCode.RESOURCE_EXHAUSTED, 1024, 1),
        ("\ud800", ErrorCode.INVALID_CONFIG, 1024, 32),
        ("x" * 20, ErrorCode.RESOURCE_EXHAUSTED, 10, 32),
    ]
    for value, code, limit, depth in cases:
        with pytest.raises(RendererError) as error:
            list(iter_json_bytes(value, limit=limit, depth=depth))
        assert error.value.code is code


def test_stream_encoder_never_emits_empty_chunks_for_large_integer() -> None:
    value = 10**4_000
    encoded_chunks = list(iter_json_bytes(value, limit=10_000, depth=32))
    assert encoded_chunks
    assert all(encoded_chunks)
    assert int(b"".join(encoded_chunks)) == value


def test_stream_encoder_rejects_unbounded_integer_conversion() -> None:
    with pytest.raises(RendererError) as error:
        list(iter_json_bytes(10**5_000, limit=100, depth=32))
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_worker_json_shape_validation_covers_success_and_failure_codes() -> None:
    validate_json_shape({"value": [None, True, 1, 1.5, "ok"]}, depth=32)

    cyclic: list[object] = []
    cyclic.append(cyclic)
    cases = [
        (cyclic, ErrorCode.INVALID_CONFIG, 32),
        ({1: "key"}, ErrorCode.INVALID_CONFIG, 32),
        ("\ud800", ErrorCode.INVALID_CONFIG, 32),
        (float("nan"), ErrorCode.INVALID_CONFIG, 32),
        (object(), ErrorCode.INVALID_CONFIG, 32),
        ([[1]], ErrorCode.RESOURCE_EXHAUSTED, 1),
    ]
    for value, code, depth in cases:
        with pytest.raises(RendererError) as error:
            validate_json_shape(value, depth=depth)
        assert error.value.code is code


def test_request_writer_and_reader_round_trip_all_operations() -> None:
    cases = [
        RendererRequest("parse_yaml", source="value: ok\n"),
        RendererRequest("compile", source="{{ value }}"),
        RendererRequest(
            "render",
            source="{{ value }}",
            digest="sha256:" + "a" * 64,
            input_value={"value": "ok", "_private": True},
        ),
        RendererRequest("parse_yaml", source=""),
        RendererRequest("compile", source=""),
    ]
    for request in cases:
        decoded, limits = read_request(_stream(request))
        assert decoded.operation == request.operation
        assert decoded.source == request.source
        assert decoded.input_value == request.input_value
        assert decoded.digest == request.digest
        assert limits == RendererLimits()


@pytest.mark.parametrize(
    "payload",
    [
        b"not-json\n",
        b"[]\n",
        json.dumps({"version": 3, "operation": "parse_yaml", "limits": {}}).encode() + b"\n",
        json.dumps({"version": 2, "operation": 1, "limits": {}}).encode() + b"\n",
        json.dumps({"version": 2, "operation": "parse_yaml", "limits": {}}).encode() + b"\n",
        json.dumps(
            {
                "version": 2,
                "operation": "parse_yaml",
                "limits": RendererLimits().as_dict(),
                "digest": "not-allowed",
            }
        ).encode()
        + b"\n",
        json.dumps(
            {
                "version": 2,
                "operation": "render",
                "limits": RendererLimits().as_dict(),
                "digest": 1,
            }
        ).encode()
        + b"\n",
        json.dumps(
            {
                "version": 2,
                "operation": "parse_yaml",
                "limits": RendererLimits().as_dict(),
                "extra": True,
            }
        ).encode()
        + b"\n",
        b"x" * (MAX_HEADER_BYTES + 1),
    ],
)
def test_header_rejects_invalid_shapes(payload: bytes) -> None:
    with pytest.raises(RendererError) as error:
        read_request(io.BytesIO(payload))
    assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.parametrize(
    "line",
    [b"bad\n", b"X 1\n", b"S -1\n", b"S 99999\n", b"I 0\n"],
)
def test_part_line_rejects_invalid_frames(line: bytes) -> None:
    with pytest.raises(RendererError):
        _part_line(line)


def _raw_request(
    operation: str,
    *parts: tuple[bytes, bytes],
    limits: RendererLimits | None = None,
) -> io.BytesIO:
    header = (
        json.dumps(
            {
                "version": 2,
                "operation": operation,
                "limits": (limits or RendererLimits()).as_dict(),
            },
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    body = b"".join(part + b" " + str(len(chunk)).encode() + b"\n" + chunk for part, chunk in parts)
    return io.BytesIO(header + body + b"Z\n")


@pytest.mark.parametrize(
    "stream",
    [
        _raw_request("parse_yaml", (b"I", b"null")),
        _raw_request("parse_yaml", (b"S", b"x"), (b"I", b"null")),
        _raw_request("render", (b"S", b"x")),
        _raw_request("unknown", (b"S", b"x")),
        io.BytesIO(b'{"version":2,"operation":"parse_yaml","limits":{}}\nS 1\n'),
    ],
)
def test_part_state_machine_rejects_invalid_transitions(stream: io.BytesIO) -> None:
    with pytest.raises(RendererError) as error:
        read_request(stream)
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_part_state_machine_covers_size_and_encoding_boundaries() -> None:
    limits = RendererLimits(yaml_bytes=1, template_bytes=1, input_bytes=1)
    with pytest.raises(RendererError) as size:
        read_request(_raw_request("parse_yaml", (b"S", b"xx"), limits=limits))
    assert size.value.code is ErrorCode.RESOURCE_EXHAUSTED

    with pytest.raises(RendererError) as unicode:
        read_request(_raw_request("parse_yaml", (b"S", b"\xff")))
    assert unicode.value.code is ErrorCode.INVALID_CONFIG

    with pytest.raises(RendererError) as constant:
        read_request(_raw_request("render", (b"S", b"x"), (b"I", b"NaN")))
    assert constant.value.code is ErrorCode.INVALID_CONFIG


def test_writer_size_boundaries_and_invalid_source_type() -> None:
    writer = _Writer()
    with pytest.raises(RendererError) as bytes_error:
        asyncio.run(
            write_request(
                writer,
                RendererRequest("parse_yaml", source=b"xx"),
                RendererLimits(yaml_bytes=1),
            )
        )
    assert bytes_error.value.code is ErrorCode.RESOURCE_EXHAUSTED

    with pytest.raises(RendererError) as text_error:
        asyncio.run(
            write_request(
                writer,
                RendererRequest("compile", source="\u00e9\u00e9"),
                RendererLimits(template_bytes=3),
            )
        )
    assert text_error.value.code is ErrorCode.RESOURCE_EXHAUSTED

    with pytest.raises(RendererError):
        asyncio.run(
            write_request(
                writer,
                RendererRequest("parse_yaml", source=cast(Any, object())),
                RendererLimits(),
            )
        )


def test_decode_header_private_helpers_reject_digest_for_source_operations() -> None:
    with pytest.raises(RendererError):
        _decode_header(
            json.dumps(
                {
                    "version": 2,
                    "operation": "compile",
                    "limits": RendererLimits().as_dict(),
                    "digest": "x",
                }
            ).encode()
            + b"\n"
        )


@pytest.mark.parametrize("part", [b"I"])
def test_writer_rejects_internal_empty_or_oversized_payload(part: bytes) -> None:
    def empty_chunks():
        yield b""

    with pytest.raises(RendererError):
        asyncio.run(_write_parts(_Writer(), part, empty_chunks()))

    def oversized_chunks():
        yield b"x" * 8193

    with pytest.raises(RendererError):
        asyncio.run(_write_parts(_Writer(), b"S", oversized_chunks()))


def test_request_helpers_cover_remaining_size_and_part_boundaries() -> None:
    with pytest.raises(RendererError) as utf8_size:
        measure_utf8_text("éé", limit=3)
    assert utf8_size.value.code is ErrorCode.RESOURCE_EXHAUSTED

    with pytest.raises(RendererError) as header_size:
        asyncio.run(
            write_request(
                _Writer(),
                RendererRequest("x" * MAX_HEADER_BYTES),
                RendererLimits(),
            )
        )
    assert header_size.value.code is ErrorCode.INVALID_CONFIG

    with pytest.raises(RendererError) as text_size:
        asyncio.run(
            write_request(
                _Writer(),
                RendererRequest("compile", source="xxx"),
                RendererLimits(template_bytes=2),
            )
        )
    assert text_size.value.code is ErrorCode.RESOURCE_EXHAUSTED

    with pytest.raises(RendererError) as surrogate:
        asyncio.run(
            write_request(
                _Writer(),
                RendererRequest("compile", source="\ud800"),
                RendererLimits(),
            )
        )
    assert surrogate.value.code is ErrorCode.INVALID_CONFIG

    render_only_header = _Writer()
    asyncio.run(
        write_request(
            render_only_header,
            RendererRequest("render", input_value=None),
            RendererLimits(),
        )
    )
    assert b"I 4\nnull" in render_only_header.data.getvalue()

    header = (
        json.dumps(
            {
                "version": 2,
                "operation": "parse_yaml",
                "limits": RendererLimits().as_dict(),
            },
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    content = header + b"S 3\nxy"
    with pytest.raises(RendererError):
        read_request(io.BytesIO(content))

    reverse = _raw_request("render", (b"S", b"x"), (b"I", b"null"))
    reverse_content = reverse.getvalue().replace(b"Z\n", b"S 1\nxZ\n")
    with pytest.raises(RendererError):
        read_request(io.BytesIO(reverse_content))

    no_parts = _raw_request("parse_yaml")
    with pytest.raises(RendererError):
        read_request(no_parts)
