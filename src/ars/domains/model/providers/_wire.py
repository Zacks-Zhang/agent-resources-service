"""direct-model 线格式：请求体映射与响应归一（纯函数，不含传输与密钥）。

响应只读取契约第 7 节声明的字段；形状不符即 ``InvalidWire``，不猜测、不补默认值。
usage 只有上游实际计量的三元组才算已知；embeddings/rerank 的冻结 usage 只要求
``prompt_tokens`` 与 ``total_tokens``，二者已知时 ``completion_tokens`` 取上游值，上游未报则记 0
（该操作没有 completion，不是对缺失计量的估算）。
"""

from __future__ import annotations

import base64
import json
import math
import struct
from typing import cast

from ars.domains.model.domain.models import Usage

from .spi import (
    ChatRequest,
    ChatResult,
    EmbeddingRequest,
    EmbeddingResult,
    RerankRequest,
    RerankResult,
)

type JsonValue = None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]
type JsonObject = dict[str, JsonValue]

_FLOAT32_BYTES = 4


class InvalidWire(Exception):
    """上游响应不是 direct-model 线格式。"""


def chat_payload(model: str, request: ChatRequest) -> JsonObject:
    messages: list[JsonValue] = [
        {"role": message.role, "content": message.content} for message in request.messages
    ]
    payload: JsonObject = {"model": model, "messages": messages}
    _put(payload, "max_completion_tokens", request.max_completion_tokens)
    _put(payload, "temperature", request.temperature)
    _put(payload, "top_p", request.top_p)
    _put(payload, "frequency_penalty", request.frequency_penalty)
    _put(payload, "presence_penalty", request.presence_penalty)
    if request.stop is not None:
        payload["stop"] = list(request.stop)
    return payload


def embedding_payload(model: str, request: EmbeddingRequest) -> JsonObject:
    payload: JsonObject = {
        "model": model,
        "input": list(request.input),
        "encoding_format": request.encoding_format,
    }
    _put(payload, "dimensions", request.dimensions)
    return payload


def rerank_payload(model: str, request: RerankRequest) -> JsonObject:
    payload: JsonObject = {
        "model": model,
        "query": request.query,
        "documents": list(request.documents),
    }
    _put(payload, "top_n", request.top_n)
    return payload


def encode_body(payload: JsonObject) -> bytes:
    return json.dumps(payload, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def parse_document(body: bytes) -> JsonObject:
    try:
        document = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise InvalidWire("document is not JSON") from None
    return _object(document)


def parse_chat(document: JsonObject, *, fallback_model: str) -> ChatResult:
    choices = _array(document.get("choices"))
    if not choices:
        raise InvalidWire("choices is empty")
    first = _object(choices[0])
    content = _object(first.get("message")).get("content")
    finish_reason = first.get("finish_reason")
    if not isinstance(content, str) or not isinstance(finish_reason, str) or not finish_reason:
        raise InvalidWire("choice shape is invalid")
    return ChatResult(
        content=content,
        finish_reason=finish_reason,
        usage=_usage(document.get("usage"), completion_required=True),
        provider_request_id=_text(document.get("id")),
        provider_model=_text(document.get("model")) or fallback_model,
    )


def parse_embeddings(
    document: JsonObject,
    *,
    fallback_model: str,
    dimensions: int | None,
    expected_count: int,
) -> EmbeddingResult:
    data = _array(document.get("data"))
    if len(data) != expected_count:
        raise InvalidWire("embedding count mismatch")
    vectors = tuple(_vector(_object(item).get("embedding"), dimensions) for item in data)
    return EmbeddingResult(
        vectors=vectors,
        usage=_usage(document.get("usage"), completion_required=False),
        provider_request_id=_text(document.get("id")),
        provider_model=_text(document.get("model")) or fallback_model,
    )


def parse_rerank(document: JsonObject, *, fallback_model: str) -> RerankResult:
    return RerankResult(
        results=tuple(_result(item) for item in _array(document.get("results"))),
        usage=_usage(document.get("usage"), completion_required=False),
        provider_request_id=_text(document.get("id")),
        provider_model=_text(document.get("model")) or fallback_model,
    )


def _put(payload: JsonObject, key: str, value: int | float | None) -> None:
    if value is not None:
        payload[key] = value


def _reject_constant(value: str) -> None:
    raise ValueError(value)


def _object(value: object) -> JsonObject:
    if not isinstance(value, dict):
        raise InvalidWire("expected an object")
    return cast(JsonObject, value)


def _array(value: object) -> list[JsonValue]:
    if not isinstance(value, list):
        raise InvalidWire("expected an array")
    return cast(list[JsonValue], value)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _nonnegative_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise InvalidWire("expected a finite number")
    return float(value)


def _usage(value: object, *, completion_required: bool) -> Usage:
    if not isinstance(value, dict):
        return Usage.unknown()
    usage = cast(JsonObject, value)
    prompt = _nonnegative_int(usage.get("prompt_tokens"))
    total = _nonnegative_int(usage.get("total_tokens"))
    completion = _nonnegative_int(usage.get("completion_tokens"))
    if prompt is None or total is None or (completion_required and completion is None):
        return Usage.unknown()
    known_completion = 0 if completion is None else completion
    if prompt + known_completion != total:
        return Usage.unknown()
    return Usage(prompt_tokens=prompt, completion_tokens=known_completion, total_tokens=total)


def _vector(value: object, dimensions: int | None) -> tuple[float, ...]:
    if isinstance(value, list):
        vector = tuple(_number(item) for item in value)
        if not vector or (dimensions is not None and len(vector) != dimensions):
            raise InvalidWire("float embedding dimensions mismatch")
        return vector
    if not isinstance(value, str):
        raise InvalidWire("embedding must be a float array or base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise InvalidWire("embedding is not valid base64") from None
    if (
        not raw
        or len(raw) % _FLOAT32_BYTES
        or (dimensions is not None and len(raw) != dimensions * _FLOAT32_BYTES)
    ):
        raise InvalidWire("base64 embedding dimensions mismatch")
    return struct.unpack(f"<{len(raw) // _FLOAT32_BYTES}f", raw)


def _result(value: object) -> tuple[int, float]:
    item = _object(value)
    index = item.get("index")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise InvalidWire("rerank index is invalid")
    return index, _number(item.get("relevance_score"))
