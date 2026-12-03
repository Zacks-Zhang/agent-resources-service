from __future__ import annotations

import json
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer.limits import MAX_QUEUE_CAPACITY
from ars.plugin_runtime.l1.renderer.protocol import (
    MAX_REQUEST_BYTES,
    decode_frame,
    decode_request,
    encode_frame,
    encode_request,
    finite_number,
    json_bytes,
    require_json_value,
)

_POSITIVE_FLOAT = 1.5


def test_default_and_lowered_limits_are_frozen_and_round_trip() -> None:
    default = RendererLimits()
    lowered = RendererLimits(
        wall_time_seconds=0.25,
        yaml_bytes=1024,
        yaml_depth=4,
        yaml_nodes=100,
        yaml_aliases=2,
        yaml_expanded_nodes=200,
        template_bytes=2048,
        ast_nodes=20,
        input_bytes=4096,
        output_bytes=2048,
        cpu_seconds=1,
        address_space_bytes=64 * 1024 * 1024,
        file_bytes=4096,
        open_files=8,
        ipc_bytes=8192,
        queue_capacity=1,
        queue_wait_seconds=0.1,
    )
    assert RendererLimits.from_dict(lowered.as_dict()) == lowered
    assert default.queue_capacity == MAX_QUEUE_CAPACITY
    attribute = "output_bytes"
    with pytest.raises(AttributeError):
        setattr(lowered, attribute, 1)


@pytest.mark.parametrize(
    "field,value",
    [
        ("wall_time_seconds", 0),
        ("wall_time_seconds", float("inf")),
        ("wall_time_seconds", True),
        ("queue_wait_seconds", 0),
        ("queue_wait_seconds", float("nan")),
        ("yaml_bytes", 0),
        ("yaml_bytes", True),
        ("yaml_depth", 33),
        ("output_bytes", 1024 * 1024 + 1),
    ],
)
def test_limit_bounds_reject_invalid_values(field: str, value: object) -> None:
    with pytest.raises(ValueError):
        values: dict[str, Any] = {field: value}
        RendererLimits(**values)


def test_limit_shape_rejects_extra_and_missing_fields() -> None:
    limits = RendererLimits().as_dict()
    with pytest.raises(ValueError):
        RendererLimits.from_dict({**limits, "extra": 1})
    missing = dict(limits)
    missing.pop("ast_nodes")
    with pytest.raises(ValueError):
        RendererLimits.from_dict(missing)
    with pytest.raises(ValueError):
        RendererLimits.from_dict(None)


def test_json_encoding_is_strict_and_bounded() -> None:
    assert json_bytes({"text": "你好"}, limit=100) == b'{"text":"\xe4\xbd\xa0\xe5\xa5\xbd"}'
    assert require_json_value([True, None, 3.5], limit=100)
    with pytest.raises(RendererError) as too_large:
        json_bytes("12345", limit=2)
    with pytest.raises(RendererError) as non_finite:
        json_bytes(float("nan"), limit=100)
    with pytest.raises(RendererError):
        json_bytes({1, 2}, limit=100)
    assert too_large.value.code is ErrorCode.RESOURCE_EXHAUSTED
    assert non_finite.value.code is ErrorCode.INVALID_CONFIG


def test_request_and_response_framing_round_trips() -> None:
    limits = RendererLimits(ipc_bytes=4096)
    frame = encode_request("compile", {"source": "{{ value }}"}, limits)
    operation, decoded_limits, payload = decode_request(frame)
    assert operation == "compile"
    assert decoded_limits == limits
    assert payload == {"source": "{{ value }}"}
    response = encode_frame({"event": "result", "value": {"ok": True}})
    assert response.endswith(b"\n")
    assert decode_frame(response) == {"event": "result", "value": {"ok": True}}


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"{}\n",
        b'{"version":1,"operation":"x","limits":{},"payload":{}}\n',
        b'{"version":2,"operation":"x","limits":null,"payload":{}}\n',
        b'{"version":1,"operation":1,"limits":null,"payload":{}}\n',
        b'{"version":1,"operation":"x","limits":null,"payload":{}}\n',
        b'{"version":1,"operation":"x","limits":null,"payload":[]}\n',
        b"not-json\n",
        b"x" * (MAX_REQUEST_BYTES + 1),
    ],
    ids=[
        "empty",
        "object",
        "limits",
        "version",
        "operation",
        "limits-null",
        "payload",
        "json",
        "oversize",
    ],
)
def test_invalid_request_frames_fail_closed(frame: bytes) -> None:
    with pytest.raises(RendererError) as error:
        decode_request(frame)
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_valid_envelope_with_non_object_payload_is_rejected() -> None:
    limits = RendererLimits()
    frame = (
        json.dumps(
            {
                "version": 1,
                "operation": "parse_yaml",
                "limits": limits.as_dict(),
                "payload": [],
            },
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    with pytest.raises(RendererError) as error:
        decode_request(frame)
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_response_decoder_and_number_validation() -> None:
    with pytest.raises(ValueError):
        decode_frame(b"not-json")
    with pytest.raises(ValueError):
        decode_frame(b"[]")
    for frame in (
        b'{"event":"result","value":NaN}',
        b'{"event":"result","value":Infinity}',
        b'{"event":"result","value":1e400}',
    ):
        with pytest.raises(ValueError):
            decode_frame(frame)
    assert decode_frame(b'{"event":"result","value":1.5}')["value"] == _POSITIVE_FLOAT
    assert finite_number(1)
    assert finite_number(_POSITIVE_FLOAT)
    assert not finite_number(True)
    assert not finite_number(float("nan"))
    assert not finite_number("1")
    assert json.loads(encode_frame({"event": "start"})) == {"event": "start"}


@pytest.mark.parametrize(
    "frame",
    [
        b'{"event":"result","value":"\\ud800"}',
        b'{"event":"result","value":["\\udc00"]}',
        b'{"event":"result","value":{"\\ud800":"value"}}',
        b'{"event":"result","value":{"nested":{"\\udc00":"value"}}}',
    ],
)
def test_response_decoder_rejects_unencodable_surrogates(frame: bytes) -> None:
    with pytest.raises(ValueError, match="malformed worker frame"):
        decode_frame(frame)


def test_response_decoder_accepts_a_valid_surrogate_pair() -> None:
    assert decode_frame(b'{"event":"result","value":"\\ud83d\\ude00"}')["value"] == "😀"
