from __future__ import annotations

import json
import math
from typing import Any

from .errors import ErrorCode, RendererError
from .limits import MAX_INPUT_BYTES, MAX_IPC_BYTES, MAX_TEMPLATE_BYTES, RendererLimits

MAX_REQUEST_BYTES = 2 * MAX_INPUT_BYTES + MAX_TEMPLATE_BYTES + 64 * 1024


def json_bytes(value: object, *, limit: int) -> bytes:
    try:
        encoded = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    if len(encoded) > limit:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    return encoded


def require_json_value(value: object, *, limit: int = MAX_INPUT_BYTES) -> bytes:
    return json_bytes(value, limit=limit)


def encode_request(
    operation: str,
    payload: dict[str, object],
    limits: RendererLimits,
) -> bytes:
    body = {
        "version": 1,
        "operation": operation,
        "limits": limits.as_dict(),
        "payload": payload,
    }
    frame = json_bytes(body, limit=MAX_REQUEST_BYTES) + b"\n"
    if len(frame) > MAX_REQUEST_BYTES:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    return frame


def decode_request(frame: bytes) -> tuple[str, RendererLimits, dict[str, Any]]:
    if not frame.endswith(b"\n") or len(frame) > MAX_REQUEST_BYTES:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    try:
        value = json.loads(frame)
        if not isinstance(value, dict) or set(value) != {
            "version",
            "operation",
            "limits",
            "payload",
        }:
            raise ValueError
        if value["version"] != 1 or not isinstance(value["operation"], str):
            raise ValueError
        limits = RendererLimits.from_dict(value["limits"])
        payload = value["payload"]
        if not isinstance(payload, dict):
            raise ValueError
    except (ValueError, TypeError, RendererError, json.JSONDecodeError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    return value["operation"], limits, payload


def encode_frame(value: dict[str, object]) -> bytes:
    return json_bytes(value, limit=MAX_IPC_BYTES) + b"\n"


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite worker frame number")
    return number


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid worker frame constant: {value}")


def _validate_utf8_strings(value: object) -> None:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def decode_frame(line: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            line,
            parse_float=_finite_float,
            parse_constant=_reject_constant,
        )
        _validate_utf8_strings(value)
    except (UnicodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("malformed worker frame") from error
    if not isinstance(value, dict):
        raise ValueError("worker frame must be an object")
    return value


def finite_number(value: object) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and not (isinstance(value, float) and not math.isfinite(value))
    )
