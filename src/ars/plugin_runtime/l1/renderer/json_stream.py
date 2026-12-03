from __future__ import annotations

import json
import math
from collections.abc import Generator
from typing import cast

from .errors import ErrorCode, RendererError

# JSON worst case is six wire bytes per input character (\u0000 .. \u001f).
_STRING_CHUNK_CHARS = 1024 // 6
JSON_CHUNK_BYTES = 1024


class _BoundedJsonEncoder:
    def __init__(self, limit: int, depth: int) -> None:
        self.limit = limit
        self.depth_limit = depth
        self.total = 0
        self.active: set[int] = set()

    def encode(self, value: object, depth: int = 1) -> Generator[bytes]:
        if depth > self.depth_limit:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        value_type = type(value)
        if value is None:
            yield self.emit(b"null")
        elif value_type is bool:
            yield self.emit(b"true" if value else b"false")
        elif value_type is int:
            yield self.integer(cast(int, value))
        elif value_type is float:
            yield self.float_value(cast(float, value))
        elif value_type is str:
            yield from self.string(cast(str, value))
        elif value_type is list:
            yield from self.sequence(cast(list[object], value), depth)
        elif value_type is dict:
            yield from self.mapping(cast(dict[object, object], value), depth)
        else:
            raise RendererError(ErrorCode.INVALID_CONFIG)

    def integer(self, value: int) -> bytes:
        try:
            return self.emit(str(value).encode())
        except (ValueError, OverflowError) as error:
            raise RendererError(ErrorCode.INVALID_CONFIG) from error

    def float_value(self, value: float) -> bytes:
        if not math.isfinite(value):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        return self.emit(repr(value).encode())

    def emit(self, data: bytes) -> bytes:
        self.total += len(data)
        if self.total > self.limit:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        return data

    def string(self, value: str) -> Generator[bytes]:
        yield self.emit(b'"')
        for start in range(0, len(value), _STRING_CHUNK_CHARS):
            chunk = value[start : start + _STRING_CHUNK_CHARS]
            try:
                chunk.encode("utf-8")
                escaped = json.dumps(chunk, ensure_ascii=False)[1:-1].encode("utf-8")
            except (ValueError, UnicodeError) as error:
                raise RendererError(ErrorCode.INVALID_CONFIG) from error
            yield self.emit(escaped)
        yield self.emit(b'"')

    def sequence(self, value: list[object], depth: int) -> Generator[bytes]:
        identity = id(value)
        self._enter(identity)
        try:
            yield self.emit(b"[")
            for index, item in enumerate(value):
                if index:
                    yield self.emit(b",")
                yield from self.encode(item, depth + 1)
            yield self.emit(b"]")
        finally:
            self.active.remove(identity)

    def mapping(self, value: dict[object, object], depth: int) -> Generator[bytes]:
        identity = id(value)
        self._enter(identity)
        try:
            yield self.emit(b"{")
            for index, (key, item) in enumerate(value.items()):
                if type(key) is not str:
                    raise RendererError(ErrorCode.INVALID_CONFIG)
                if index:
                    yield self.emit(b",")
                yield from self.string(key)
                yield self.emit(b":")
                yield from self.encode(item, depth + 1)
            yield self.emit(b"}")
        finally:
            self.active.remove(identity)

    def _enter(self, identity: int) -> None:
        if identity in self.active:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        self.active.add(identity)


def iter_json_bytes(value: object, *, limit: int, depth: int) -> Generator[bytes]:
    encoder = _BoundedJsonEncoder(limit, depth)
    buffer = bytearray()
    for chunk in encoder.encode(value):
        if buffer and len(buffer) + len(chunk) > JSON_CHUNK_BYTES:
            yield bytes(buffer)
            buffer.clear()
        buffer.extend(chunk)
    yield bytes(buffer)


class _JsonShapeValidator:
    def __init__(self, depth: int) -> None:
        self.depth = depth
        self.active: set[int] = set()

    def validate(self, value: object) -> None:
        self._visit(value, 1)

    def _visit(self, current: object, current_depth: int) -> None:
        if current_depth > self.depth:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        if self._scalar(current):
            return
        if type(current) not in {list, dict}:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        identity = id(current)
        if identity in self.active:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        self.active.add(identity)
        try:
            if type(current) is list:
                for item in cast(list[object], current):
                    self._visit(item, current_depth + 1)
            else:
                for key, item in cast(dict[object, object], current).items():
                    if type(key) is not str:
                        raise RendererError(ErrorCode.INVALID_CONFIG)
                    self._visit(key, current_depth + 1)
                    self._visit(item, current_depth + 1)
        finally:
            self.active.remove(identity)

    @staticmethod
    def _scalar(current: object) -> bool:
        current_type = type(current)
        if current is None or current_type is bool or current_type is int:
            return True
        if current_type is float:
            if not math.isfinite(cast(float, current)):
                raise RendererError(ErrorCode.INVALID_CONFIG)
            return True
        if current_type is str:
            try:
                cast(str, current).encode("utf-8")
            except UnicodeError as error:
                raise RendererError(ErrorCode.INVALID_CONFIG) from error
            return True
        return False


def validate_json_shape(value: object, *, depth: int) -> None:
    _JsonShapeValidator(depth).validate(value)


def validate_json_bytes(value: object, *, limit: int, depth: int) -> int:
    encoder = _BoundedJsonEncoder(limit, depth)
    for _ in encoder.encode(value):
        pass
    return encoder.total
