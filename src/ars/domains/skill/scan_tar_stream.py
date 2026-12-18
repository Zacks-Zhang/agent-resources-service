"""有界、低层增量解压的 tar 字节流原语。"""

from __future__ import annotations

import bz2
import lzma
import zlib
from dataclasses import dataclass
from io import BytesIO
from typing import Protocol, cast

_CHUNK_BYTES = 8 * 1024
_INPUT_CHUNK_BYTES = 64 * 1024


class _Readable(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class _ZlibDecompressor(Protocol):
    @property
    def unconsumed_tail(self) -> bytes: ...

    @property
    def unused_data(self) -> bytes: ...

    @property
    def eof(self) -> bool: ...

    def decompress(self, data: bytes, max_length: int = 0, /) -> bytes: ...


class _BudgetExceeded(ValueError):
    """归档声明与实际读取不一致，硬预算已阻止继续读取。"""


@dataclass(slots=True)
class _ReadBudget:
    limit: int
    used: int = 0

    @property
    def remaining(self) -> int:
        return self.limit - self.used

    def consume(self, amount: int) -> None:
        if amount < 0 or amount > self.remaining:
            raise _BudgetExceeded("archive read exceeds the hard memory budget")
        self.used += amount


class _BoundedTarStream:
    """把解压流的全部输出（header、PAX、skip、payload）计入同一硬预算。"""

    def __init__(self, stream: object, budget: _ReadBudget) -> None:
        self._stream = cast(_Readable, stream)
        self._budget = budget
        self._pos = 0
        self._cache = bytearray()
        self.closed = False

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def _fill_to(self, target: int) -> None:
        while len(self._cache) < target:
            missing = target - len(self._cache)
            if self._budget.remaining <= 0:
                raise _BudgetExceeded("tar skip exceeds the hard memory budget")
            allowed = min(missing, _CHUNK_BYTES, self._budget.remaining)
            data = self._stream.read(allowed)
            if not data:
                raise EOFError("tar seek beyond the end of the stream")
            self._budget.consume(len(data))
            self._cache.extend(data)

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunks: list[bytes] = []
            if self._pos < len(self._cache):
                chunks.append(bytes(self._cache[self._pos :]))
                self._pos = len(self._cache)
            while self._budget.remaining > 0:
                allowed = min(_CHUNK_BYTES, self._budget.remaining)
                data = self._stream.read(allowed)
                if not data:
                    break
                self._budget.consume(len(data))
                self._cache.extend(data)
                self._pos += len(data)
                chunks.append(data)
            return b"".join(chunks)
        if size == 0:
            return b""
        if self._pos < len(self._cache):
            end = min(self._pos + size, len(self._cache))
            data = bytes(self._cache[self._pos : end])
            self._pos = end
            return data
        if size > self._budget.remaining:
            raise _BudgetExceeded("tar decompression exceeds the hard memory budget")
        data = self._stream.read(size)
        if not data:
            return b""
        if len(data) > self._budget.remaining:
            raise _BudgetExceeded("tar decompression exceeds the hard memory budget")
        self._budget.consume(len(data))
        self._cache.extend(data)
        self._pos += len(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 1:
            target = self._pos + offset
        elif whence == 0:
            target = offset
        else:
            raise OSError("unsupported seek mode for bounded tar stream")
        if target < 0:
            raise OSError("negative seek target")
        if target <= len(self._cache):
            self._pos = target
            return target
        self._fill_to(target)
        self._pos = target
        return target

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            close = getattr(self._stream, "close", None)
            if callable(close):
                close()

    def __enter__(self) -> _BoundedTarStream:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _DecompressedStream:
    """低层增量解压：每次最多产出调用者允许的字节数，不预取超额输出。"""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._input_pos = 0
        self._pending = b""
        self._finished = False
        self._kind = "gzip" if data[:2] == b"\x1f\x8b" else "bz2" if data[:3] == b"BZh" else "xz"
        self._gzip: _ZlibDecompressor | None = None
        self._bz2: bz2.BZ2Decompressor | None = None
        self._xz: lzma.LZMADecompressor | None = None
        if self._kind == "gzip":
            self._gzip = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self._kind == "bz2":
            self._bz2 = bz2.BZ2Decompressor()
        else:
            self._xz = lzma.LZMADecompressor()

    def _input_chunk(self) -> bytes:
        if self._pending:
            chunk = self._pending
            self._pending = b""
            return chunk
        end = min(self._input_pos + _INPUT_CHUNK_BYTES, len(self._data))
        chunk = self._data[self._input_pos : end]
        self._input_pos = end
        return chunk

    def _reset_after_end(self, unused: bytes) -> None:
        self._pending = unused
        if not unused and self._input_pos >= len(self._data):
            self._finished = True
            return
        if self._kind == "gzip":
            self._gzip = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self._kind == "bz2":
            self._bz2 = bz2.BZ2Decompressor()
        else:
            self._xz = lzma.LZMADecompressor()

    def _gzip_step(self, limit: int) -> bytes:
        assert self._gzip is not None
        chunk = self._gzip.unconsumed_tail or self._input_chunk()
        if not chunk:
            raise zlib.error("incomplete gzip stream")
        output = self._gzip.decompress(chunk, limit)
        if self._gzip.eof:
            self._reset_after_end(self._gzip.unused_data)
        return output

    def _bz2_step(self, limit: int) -> bytes:
        assert self._bz2 is not None
        chunk = self._input_chunk() if self._bz2.needs_input else b""
        if not chunk and self._bz2.needs_input:
            raise EOFError("incomplete bzip2 stream")
        output = self._bz2.decompress(chunk, limit)
        if self._bz2.eof:
            self._reset_after_end(self._bz2.unused_data)
        return output

    def _xz_step(self, limit: int) -> bytes:
        assert self._xz is not None
        chunk = self._input_chunk() if self._xz.needs_input else b""
        if not chunk and self._xz.needs_input:
            raise EOFError("incomplete xz stream")
        output = self._xz.decompress(chunk, limit)
        if self._xz.eof:
            self._reset_after_end(self._xz.unused_data)
        return output

    def _step(self, limit: int) -> bytes:
        while not self._finished:
            if self._kind == "gzip":
                output = self._gzip_step(limit)
            elif self._kind == "bz2":
                output = self._bz2_step(limit)
            else:
                output = self._xz_step(limit)
            if output:
                return output
        return b""

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        target = size if size > 0 else None
        output = bytearray()
        while target is None or len(output) < target:
            limit = target - len(output) if target is not None else _CHUNK_BYTES
            chunk = self._step(limit)
            if not chunk:
                break
            output.extend(chunk)
        return bytes(output)

    def close(self) -> None:
        self._pending = b""


def _decompressed_stream(data: bytes) -> object:
    if data[:2] != b"\x1f\x8b" and data[:3] != b"BZh" and data[:6] != b"\xfd7zXZ\x00":
        return BytesIO(data)
    return _DecompressedStream(data)
