"""R4-P1-1 的流边界：预算、随机访问与低层解压终止条件。"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import zlib

import pytest

from ars.domains.skill.scan_tar_stream import (
    _BoundedTarStream,
    _BudgetExceeded,
    _decompressed_stream,
    _DecompressedStream,
    _ReadBudget,
)

READ_CHUNK = 1009
FORWARD_OFFSET = 2
FORWARD_SIZE = 4


class _OverlongReader:
    def read(self, size: int = -1) -> bytes:
        return b"x" * (size + 1)


class _CloseableReader(io.BytesIO):
    def __init__(self, payload: bytes) -> None:
        super().__init__(payload)
        self.close_calls = 0

    def close(self) -> None:
        self.close_calls += 1
        super().close()


class _ReadOnly:
    def read(self, size: int = -1) -> bytes:
        return b""


def _compress(codec: str, payload: bytes) -> bytes:
    if codec == "gzip":
        return gzip.compress(payload, mtime=0)
    if codec == "bz2":
        return bz2.compress(payload)
    if codec == "xz":
        return lzma.compress(payload)
    raise AssertionError(codec)


def test_bounded_stream_tracks_cache_forward_and_backward_positions() -> None:
    stream = _BoundedTarStream(io.BytesIO(b"abcdef"), _ReadBudget(3))

    assert stream.readable() is True
    assert stream.writable() is False
    assert stream.seekable() is True
    assert stream.tell() == 0
    assert stream.read(0) == b""
    assert stream.read(2) == b"ab"
    assert stream.seek(-1, io.SEEK_CUR) == 1
    assert stream.read(2) == b"b"
    assert stream.seek(0) == 0
    assert stream.read(-1) == b"abc"
    with pytest.raises(_BudgetExceeded, match="hard memory budget"):
        stream.read(1)


def test_bounded_stream_rejects_budget_overflow_eof_seek_and_bad_readers() -> None:
    budget = _ReadBudget(2)
    with pytest.raises(_BudgetExceeded):
        budget.consume(-1)
    with pytest.raises(_BudgetExceeded):
        budget.consume(3)
    assert _BoundedTarStream(io.BytesIO(), _ReadBudget(2)).read(1) == b""
    assert _BoundedTarStream(io.BytesIO(), _ReadBudget(2)).read(-1) == b""
    assert _BoundedTarStream(io.BytesIO(b"xy"), _ReadBudget(5)).read(-1) == b"xy"
    assert _BoundedTarStream(io.BytesIO(b"abcdef"), _ReadBudget(3)).read(-1) == b"abc"
    with pytest.raises(_BudgetExceeded, match="hard memory budget"):
        _BoundedTarStream(_OverlongReader(), _ReadBudget(2)).read(2)
    with pytest.raises(_BudgetExceeded, match="tar skip"):
        _BoundedTarStream(io.BytesIO(b"abc"), _ReadBudget(1)).seek(2)
    with pytest.raises(EOFError):
        _BoundedTarStream(io.BytesIO(b"a"), _ReadBudget(2)).seek(2)
    stream = _BoundedTarStream(io.BytesIO(b"abc"), _ReadBudget(3))
    with pytest.raises(OSError, match="unsupported seek"):
        stream.seek(0, io.SEEK_END)
    with pytest.raises(OSError, match="negative seek"):
        stream.seek(-1)


def test_bounded_stream_close_is_idempotent_and_tolerates_no_close_method() -> None:
    closeable = _CloseableReader(b"a")
    stream = _BoundedTarStream(closeable, _ReadBudget(1))
    stream.close()
    stream.close()
    assert stream.closed is True
    assert closeable.close_calls == 1

    no_close = _BoundedTarStream(_ReadOnly(), _ReadBudget(1))
    no_close.close()
    assert no_close.closed is True


def test_bounded_stream_forward_seek_and_context_manager_keep_the_budget() -> None:
    budget = _ReadBudget(FORWARD_SIZE)
    forward = _BoundedTarStream(io.BytesIO(b"abcd"), budget)

    with forward as entered:
        assert entered is forward
        assert forward.seek(FORWARD_OFFSET) == FORWARD_OFFSET
        assert budget.used == FORWARD_OFFSET
        assert forward.read(FORWARD_OFFSET) == b"cd"
    assert budget.used == FORWARD_SIZE
    assert forward.closed is True


@pytest.mark.parametrize("codec", ["gzip", "bz2", "xz"])
def test_incremental_decompressor_never_emits_more_than_requested(codec: str) -> None:
    payload = b"".join(hashlib.sha256(index.to_bytes(4, "big")).digest() for index in range(4096))
    compressed = _compress(codec, payload)
    stream = _decompressed_stream(compressed)

    assert isinstance(stream, _DecompressedStream)
    assert stream.read(0) == b""
    pieces = []
    while True:
        chunk = stream.read(READ_CHUNK)
        assert len(chunk) <= READ_CHUNK
        if not chunk:
            break
        pieces.append(chunk)
    assert b"".join(pieces) == payload
    assert stream.read(1) == b""
    stream.close()


@pytest.mark.parametrize("codec", ["gzip", "bz2", "xz"])
def test_concatenated_compressed_streams_reset_without_losing_pending_input(codec: str) -> None:
    first = b"first" * 1000
    second = b"second" * 1000
    compressed = _compress(codec, first) + _compress(codec, second)
    stream = _decompressed_stream(compressed)

    assert isinstance(stream, _DecompressedStream)
    assert stream.read() == first + second
    assert stream.read() == b""


@pytest.mark.parametrize(
    "codec,error_type",
    [("gzip", zlib.error), ("bz2", EOFError), ("xz", EOFError)],
)
def test_truncated_compressed_stream_fails_instead_of_reporting_clean_eof(
    codec: str, error_type: type[Exception]
) -> None:
    compressed = _compress(codec, b"payload")[:10]
    stream = _decompressed_stream(compressed)

    assert isinstance(stream, _DecompressedStream)
    with pytest.raises(error_type):
        stream.read()


def test_uncompressed_stream_is_a_plain_bounded_buffer() -> None:
    stream = _decompressed_stream(b"raw tar bytes")

    assert isinstance(stream, io.BytesIO)
    assert stream.read() == b"raw tar bytes"
