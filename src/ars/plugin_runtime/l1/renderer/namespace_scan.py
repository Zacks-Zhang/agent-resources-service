from __future__ import annotations

import asyncio
import contextlib
import math
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

SCAN_GONE = 0
SCAN_STILL_PRESENT = 10
SCAN_ERROR = 11
_SCAN_ARGUMENT_COUNT = 3


class ProcessGroupCleanupError(RuntimeError):
    pass


SCAN_STOP_SECONDS = 0.2
SCAN_RESPONSE_RESERVE_SECONDS = 0.02
NAMESPACE_SCAN_COMMAND = (
    sys.executable,
    "-S",
    "-I",
    "-c",
    "import runpy,sys;p=sys.argv.pop(1);runpy.run_path(p,run_name='__main__')",
    str(Path(__file__).resolve()),
)


def namespace_has_members(inode: int) -> bool:
    with os.scandir("/proc") as entries:
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            try:
                if os.stat(f"{entry.path}/ns/pid").st_ino == inode:
                    return True
            except OSError:
                continue
    return False


def wait_for_namespace(
    inode: int,
    timeout_seconds: float,
    poll_seconds: float,
) -> int:
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            if not namespace_has_members(inode):
                return SCAN_GONE
        except OSError:
            return SCAN_ERROR
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return SCAN_STILL_PRESENT
        time.sleep(min(poll_seconds, remaining))


def _scan(argv: Sequence[str]) -> int:
    if len(argv) != _SCAN_ARGUMENT_COUNT:
        return SCAN_ERROR
    try:
        inode = int(argv[0])
        timeout_seconds = float(argv[1])
        poll_seconds = float(argv[2])
    except ValueError:
        return SCAN_ERROR
    if (
        inode <= 0
        or not math.isfinite(timeout_seconds)
        or timeout_seconds < 0
        or not math.isfinite(poll_seconds)
        or poll_seconds <= 0
    ):
        return SCAN_ERROR
    return wait_for_namespace(inode, timeout_seconds, poll_seconds)


def serve(input_stream: BinaryIO, output_stream: BinaryIO) -> int:
    responses = {
        SCAN_GONE: b"gone\n",
        SCAN_STILL_PRESENT: b"present\n",
        SCAN_ERROR: b"error\n",
    }
    for raw in input_stream:
        try:
            result = _scan(raw.decode("ascii").split())
        except UnicodeDecodeError:
            result = SCAN_ERROR
        output_stream.write(responses[result])
        output_stream.flush()
    return 0


def main(argv: Sequence[str]) -> int:
    if not argv:
        return serve(sys.stdin.buffer, sys.stdout.buffer)
    return _scan(argv)


class NamespaceScanner:
    def __init__(self, command: tuple[str, ...] = NAMESPACE_SCAN_COMMAND) -> None:
        self._command = command
        self._process: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()

    async def wait_gone(self, inode: int, timeout_seconds: float) -> bool:
        if timeout_seconds <= 0:
            return False
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds
        lock_acquired = False
        process: asyncio.subprocess.Process | None = None
        try:
            async with asyncio.timeout_at(deadline):
                await self._lock.acquire()
                lock_acquired = True
                process = await self._ensure_process()
                assert process.stdin is not None
                assert process.stdout is not None
                scan_timeout = max(
                    0.0,
                    deadline - loop.time() - SCAN_RESPONSE_RESERVE_SECONDS,
                )
                process.stdin.write(f"{inode} {scan_timeout} {0.01:.6f}\n".encode("ascii"))
                await process.stdin.drain()
                response = await process.stdout.readline()
            if response == b"gone\n":
                return True
            if response == b"present\n":
                return False
            await self._cleanup_interrupted(lock_acquired, process)
            raise ProcessGroupCleanupError("execution namespace scanner returned an invalid result")
        except TimeoutError:
            await self._cleanup_interrupted(lock_acquired, process)
            return False
        except asyncio.CancelledError:
            await self._cleanup_interrupted(lock_acquired, process)
            raise
        except (BrokenPipeError, OSError) as error:
            await self._cleanup_interrupted(lock_acquired, process)
            raise ProcessGroupCleanupError("execution namespace scanner protocol failed") from error
        finally:
            if lock_acquired:
                self._lock.release()

    async def close(self) -> None:
        async with self._lock:
            await self._terminate_locked()

    async def _ensure_process(self) -> asyncio.subprocess.Process:
        if self._process is not None and self._process.returncode is None:
            return self._process
        self._process = await asyncio.create_subprocess_exec(
            *self._command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
            cwd="/",
        )
        return self._process

    async def _cleanup_interrupted(
        self,
        lock_acquired: bool,
        process: asyncio.subprocess.Process | None,
    ) -> None:
        if lock_acquired and process is not None:
            await self._terminate_locked()

    async def _terminate_locked(self) -> None:
        process = self._process
        if process is None:
            return
        if process.stdin is not None:
            process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(), SCAN_STOP_SECONDS)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            try:
                await asyncio.wait_for(process.wait(), SCAN_STOP_SECONDS)
            except TimeoutError as error:
                raise ProcessGroupCleanupError(
                    "execution namespace scanner could not be reaped"
                ) from error
        self._process = None


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
