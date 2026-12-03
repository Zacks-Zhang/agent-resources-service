from __future__ import annotations

import asyncio
import io
import os
import runpy
import sys
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from ars.plugin_runtime.l1.renderer import namespace_scan


class _Entries:
    def __init__(self, values: Sequence[object]) -> None:
        self.values = values

    def __enter__(self) -> Sequence[object]:
        return self.values

    def __exit__(self, *args: object) -> None:
        del args


def test_namespace_has_members_filters_names_and_tolerates_disappearing_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = [
        SimpleNamespace(name="self", path="/proc/self"),
        SimpleNamespace(name="41", path="/proc/41"),
        SimpleNamespace(name="42", path="/proc/42"),
    ]
    inodes = {"/proc/self/ns/pid": 10, "/proc/42/ns/pid": 20}
    original_stat = namespace_scan.os.stat

    def stat(
        path: str,
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> object:
        if path == "/proc/41/ns/pid":
            raise FileNotFoundError(path)
        if path in inodes:
            return SimpleNamespace(st_ino=inodes[path])
        return original_stat(
            path,
            dir_fd=dir_fd,
            follow_symlinks=follow_symlinks,
        )

    monkeypatch.setattr(namespace_scan.os, "scandir", lambda path: _Entries(entries))
    monkeypatch.setattr(namespace_scan.os, "stat", stat)
    assert namespace_scan.namespace_has_members(20)
    assert not namespace_scan.namespace_has_members(99)


def test_wait_for_namespace_reports_gone_error_present_and_poll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(namespace_scan, "namespace_has_members", lambda inode: False)
    assert namespace_scan.wait_for_namespace(1, 1.0, 0.01) == namespace_scan.SCAN_GONE

    def failed(inode: int) -> bool:
        del inode
        raise OSError("proc unavailable")

    monkeypatch.setattr(namespace_scan, "namespace_has_members", failed)
    assert namespace_scan.wait_for_namespace(1, 1.0, 0.01) == namespace_scan.SCAN_ERROR

    values = iter([True, False])
    sleeps: list[float] = []
    monkeypatch.setattr(
        namespace_scan,
        "namespace_has_members",
        lambda inode: next(values),
    )
    monkeypatch.setattr(namespace_scan.time, "sleep", sleeps.append)
    assert namespace_scan.wait_for_namespace(1, 1.0, 0.01) == namespace_scan.SCAN_GONE
    assert sleeps == [0.01]

    ticks = iter([0.0, 2.0])
    monkeypatch.setattr(namespace_scan, "namespace_has_members", lambda inode: True)
    monkeypatch.setattr(namespace_scan.time, "monotonic", lambda: next(ticks))
    assert namespace_scan.wait_for_namespace(1, 1.0, 0.01) == namespace_scan.SCAN_STILL_PRESENT


def test_namespace_scan_serve_handles_persistent_protocol(monkeypatch: pytest.MonkeyPatch) -> None:
    results = iter(
        [
            namespace_scan.SCAN_GONE,
            namespace_scan.SCAN_STILL_PRESENT,
            namespace_scan.SCAN_ERROR,
        ]
    )
    monkeypatch.setattr(namespace_scan, "_scan", lambda argv: next(results))
    output = io.BytesIO()
    assert (
        namespace_scan.serve(
            io.BytesIO(b"1 0 0.01\n2 0 0.01\n3 0 0.01\n\xff\n"),
            output,
        )
        == 0
    )
    assert output.getvalue() == b"gone\npresent\nerror\nerror\n"


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["bad", "1", "0.01"],
        ["0", "1", "0.01"],
        ["1", "nan", "0.01"],
        ["1", "-1", "0.01"],
        ["1", "1", "inf"],
        ["1", "1", "0"],
    ],
)
def test_namespace_scan_main_rejects_invalid_arguments(argv: list[str]) -> None:
    assert namespace_scan._scan(argv) == namespace_scan.SCAN_ERROR


def test_namespace_scan_main_dispatches_empty_argv_to_persistent_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[object, object]] = []

    def serve(input_stream: object, output_stream: object) -> int:
        calls.append((input_stream, output_stream))
        return 0

    monkeypatch.setattr(namespace_scan, "serve", serve)
    assert namespace_scan.main([]) == 0
    assert calls == [(sys.stdin.buffer, sys.stdout.buffer)]


def test_namespace_scan_main_delegates_valid_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, float, float]] = []

    def wait(inode: int, timeout_seconds: float, poll_seconds: float) -> int:
        calls.append((inode, timeout_seconds, poll_seconds))
        return namespace_scan.SCAN_GONE

    monkeypatch.setattr(namespace_scan, "wait_for_namespace", wait)
    assert namespace_scan.main(["42", "1.5", "0.01"]) == namespace_scan.SCAN_GONE
    assert calls == [(42, 1.5, 0.01)]


def test_namespace_scan_module_entrypoint_uses_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "argv", ["namespace_scan", "1", "0", "0.01"])
    with pytest.raises(SystemExit) as exit_error:
        runpy.run_path(str(Path(namespace_scan.__file__)), run_name="__main__")
    assert exit_error.value.code in {
        namespace_scan.SCAN_GONE,
        namespace_scan.SCAN_STILL_PRESENT,
        namespace_scan.SCAN_ERROR,
    }


def _process_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.asyncio
async def test_namespace_scanner_reuses_one_process_and_reaps_it_on_close(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "scanner.pid"
    command = (
        sys.executable,
        "-I",
        "-c",
        "import os,sys,time\nfrom pathlib import Path\n"
        f"Path({str(marker)!r}).write_text(str(os.getpid()))\n"
        "for line in sys.stdin.buffer:\n"
        " value=int(line.split()[0])\n"
        " sys.stdout.buffer.write(b'gone\\n' if value == 1 else b'present\\n')\n"
        " sys.stdout.buffer.flush()\n",
    )
    scanner = namespace_scan.NamespaceScanner(command)
    assert await scanner.wait_gone(1, 1)
    first_pid = int(marker.read_text())
    assert await scanner.wait_gone(2, 1) is False
    assert int(marker.read_text()) == first_pid
    await scanner.close()
    assert not _process_exists(first_pid)


@pytest.mark.asyncio
async def test_namespace_scanner_timeout_and_cancel_reap_the_process(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "slow-scanner.pid"
    command = (
        sys.executable,
        "-I",
        "-c",
        "import os,sys,time\nfrom pathlib import Path\n"
        f"Path({str(marker)!r}).write_text(str(os.getpid()))\n"
        "for _ in sys.stdin.buffer: time.sleep(30)\n",
    )
    scanner = namespace_scan.NamespaceScanner(command)
    assert await scanner.wait_gone(1, 0.05) is False
    first_pid = int(marker.read_text())
    assert not _process_exists(first_pid)

    pending = asyncio.create_task(scanner.wait_gone(2, 5))
    for _ in range(100):
        if marker.read_text() == str(scanner._process.pid if scanner._process else ""):
            break
        await asyncio.sleep(0.001)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    second_pid = int(marker.read_text())
    assert not _process_exists(second_pid)


@pytest.mark.asyncio
async def test_namespace_scanner_maps_invalid_protocol_and_zero_deadline(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "invalid-scanner.pid"
    command = (
        sys.executable,
        "-I",
        "-c",
        "import os,sys\nfrom pathlib import Path\n"
        f"Path({str(marker)!r}).write_text(str(os.getpid()))\n"
        "for _ in sys.stdin.buffer:\n"
        " sys.stdout.buffer.write(b'invalid\\n')\n"
        " sys.stdout.buffer.flush()\n",
    )
    scanner = namespace_scan.NamespaceScanner(command)
    assert await scanner.wait_gone(1, 0) is False
    with pytest.raises(namespace_scan.ProcessGroupCleanupError, match="invalid result"):
        await scanner.wait_gone(1, 1)
    pid = int(marker.read_text())
    assert not _process_exists(pid)


@pytest.mark.asyncio
async def test_namespace_scanner_protocol_io_error_is_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scanner = namespace_scan.NamespaceScanner()

    class BrokenInput:
        def write(self, value: bytes) -> None:
            del value
            raise BrokenPipeError

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    class BrokenProcess:
        returncode: int | None = None
        stdin = BrokenInput()
        stdout = SimpleNamespace()

        async def wait(self) -> int:
            self.returncode = -1
            return -1

    process = BrokenProcess()
    monkeypatch.setattr(scanner, "_ensure_process", lambda: asyncio.sleep(0, result=process))
    scanner._process = cast(asyncio.subprocess.Process, process)
    with pytest.raises(namespace_scan.ProcessGroupCleanupError, match="protocol failed"):
        await scanner.wait_gone(1, 1)


@pytest.mark.asyncio
async def test_namespace_scanner_terminate_covers_missing_stdin_and_stuck_reap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class NoStdinProcess:
        returncode = None
        stdin = None

        async def wait(self) -> int:
            self.returncode = 0
            return 0

    scanner = namespace_scan.NamespaceScanner()
    scanner._process = cast(asyncio.subprocess.Process, NoStdinProcess())
    await scanner._terminate_locked()
    assert scanner._process is None

    class StuckProcess:
        returncode = None
        stdin = SimpleNamespace(close=lambda: None)

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            await asyncio.Event().wait()
            return 0

    monkeypatch.setattr(namespace_scan, "SCAN_STOP_SECONDS", 0.01)
    scanner._process = cast(asyncio.subprocess.Process, StuckProcess())
    with pytest.raises(namespace_scan.ProcessGroupCleanupError, match="could not be reaped"):
        await scanner._terminate_locked()
    assert scanner._process is not None
