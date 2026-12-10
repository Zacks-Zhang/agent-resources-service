from __future__ import annotations

import asyncio
import contextlib
import importlib.util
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

_TIMEOUT_UPPER_BOUND_SECONDS = 0.08
_EXPECTED_RESTART_ATTEMPT = 2
_MUTMUT_TRAMPOLINE_IMPORT = (
    "from mutmut.mutation.trampoline import wrap_in_trampoline as _mutmut_mutated, MutantDict"
)
_INSTRUMENTED_MODULE_NAME = "ars_namespace_scan_instrumented"
_SCANNER_PROTOCOL_RESPONSES = frozenset({b"gone\n", b"present\n", b"error\n"})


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


def _open_fd_count() -> int:
    for path in ("/proc/self/fd", "/dev/fd"):
        if os.path.isdir(path):
            return len(os.listdir(path))
    raise AssertionError("platform exposes neither /proc/self/fd nor /dev/fd")


def _instrumented_default_command(tmp_path: Path) -> tuple[str, ...]:
    """Return the default scanner command of a mutmut-instrumented module."""
    source_lines = (
        Path(str(namespace_scan.__file__)).read_text(encoding="utf-8").splitlines(keepends=True)
    )
    assert source_lines[0].startswith("from __future__ import annotations")
    instrumented_source = tmp_path / "namespace_scan_instrumented.py"
    instrumented_source.write_text(
        "".join([source_lines[0], f"{_MUTMUT_TRAMPOLINE_IMPORT}\n", *source_lines[1:]]),
        encoding="utf-8",
    )
    spec = importlib.util.spec_from_file_location(
        _INSTRUMENTED_MODULE_NAME,
        instrumented_source,
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    command = vars(module)["NAMESPACE_SCAN_COMMAND"]
    assert isinstance(command, tuple)
    return cast(tuple[str, ...], command)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="real /proc pid namespace membership requires Linux",
)
@pytest.mark.asyncio
async def test_default_scanner_child_survives_mutmut_instrumented_module(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial_fds = _open_fd_count()
    monkeypatch.setattr(namespace_scan, "SCAN_RESPONSE_RESERVE_SECONDS", 0.5)
    scanner = namespace_scan.NamespaceScanner(_instrumented_default_command(tmp_path))
    assert await scanner.wait_gone(os.stat("/proc/self/ns/pid").st_ino, 1) is False
    process = scanner._process
    assert process is not None
    pid = process.pid
    await scanner.close()
    assert process.returncode is not None
    assert not _process_exists(pid)
    assert _open_fd_count() == initial_fds


@pytest.mark.asyncio
async def test_default_scanner_child_answers_protocol_and_ignores_pythonpath(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = _instrumented_default_command(tmp_path)
    shadow_root = tmp_path / "shadow"
    shadow_package = shadow_root / "ars" / "plugin_runtime" / "l1" / "renderer"
    shadow_package.mkdir(parents=True)
    for package in (
        shadow_root / "ars",
        shadow_root / "ars" / "plugin_runtime",
        shadow_root / "ars" / "plugin_runtime" / "l1",
        shadow_package,
    ):
        (package / "__init__.py").write_text("", encoding="utf-8")
    marker = tmp_path / "shadow-imported"
    (shadow_package / "namespace_scan.py").write_text(
        "import pathlib, sys\n"
        f"pathlib.Path({str(marker)!r}).write_text('shadow')\n"
        "for _ in sys.stdin.buffer:\n"
        "    sys.stdout.buffer.write(b'gone\\n')\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(shadow_root))
    process = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        cwd="/",
    )
    assert process.stdin is not None
    assert process.stdout is not None
    with contextlib.suppress(BrokenPipeError, ConnectionResetError):
        process.stdin.write(b"1 0 0.01\n")
        await process.stdin.drain()
    response = await process.stdout.readline()
    process.stdin.close()
    returncode = await process.wait()
    assert response in _SCANNER_PROTOCOL_RESPONSES
    assert returncode == 0
    assert not marker.exists()


@pytest.mark.asyncio
async def test_namespace_scanner_reuses_one_process_and_reaps_it_on_close(
    tmp_path: Path,
) -> None:
    initial_fds = _open_fd_count()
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
    first_process = scanner._process
    assert first_process is not None
    first_pid = first_process.pid
    assert first_pid == int(marker.read_text())
    assert await scanner.wait_gone(2, 1) is False
    assert scanner._process is first_process
    assert int(marker.read_text()) == first_pid
    await scanner.close()
    assert first_process.returncode is not None
    assert first_process.stdin is not None
    assert first_process.stdin.is_closing()
    assert not _process_exists(first_pid)
    assert _open_fd_count() == initial_fds


@pytest.mark.asyncio
async def test_namespace_scanner_timeout_and_cancel_reap_the_process(
    tmp_path: Path,
) -> None:
    initial_fds = _open_fd_count()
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
    pending_timeout = asyncio.create_task(scanner.wait_gone(1, 0.05))
    first_process: asyncio.subprocess.Process | None = None
    for _ in range(100):
        first_process = scanner._process
        if (
            first_process is not None
            and marker.exists()
            and marker.read_text() == str(first_process.pid)
        ):
            break
        await asyncio.sleep(0.001)
    assert first_process is not None
    first_pid = first_process.pid
    assert marker.read_text() == str(first_pid)
    assert await pending_timeout is False
    assert first_process.returncode is not None
    assert first_process.stdin is not None
    assert first_process.stdin.is_closing()
    assert not _process_exists(first_pid)
    assert _open_fd_count() == initial_fds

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
async def test_namespace_scanner_timeout_covers_lock_wait(tmp_path: Path) -> None:
    initial_fds = _open_fd_count()
    marker = tmp_path / "lock-scanner.pid"
    command = (
        sys.executable,
        "-I",
        "-c",
        "import os,sys\nfrom pathlib import Path\n"
        f"Path({str(marker)!r}).write_text(str(os.getpid()))\n"
        "for line in sys.stdin.buffer:\n"
        " sys.stdout.buffer.write(b'present\\n')\n"
        " sys.stdout.buffer.flush()\n",
    )
    scanner = namespace_scan.NamespaceScanner(command)
    await scanner._lock.acquire()

    async def release_lock() -> None:
        await asyncio.sleep(0.12)
        if scanner._lock.locked():
            scanner._lock.release()

    released = asyncio.create_task(release_lock())
    started = asyncio.get_running_loop().time()
    assert await scanner.wait_gone(1, 0.01) is False
    elapsed = asyncio.get_running_loop().time() - started
    await released
    if scanner._lock.locked():
        scanner._lock.release()

    assert elapsed < _TIMEOUT_UPPER_BOUND_SECONDS
    assert scanner._process is None
    assert not marker.exists()
    assert _open_fd_count() == initial_fds


@pytest.mark.asyncio
async def test_namespace_scanner_timeout_covers_slow_startup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scanner = namespace_scan.NamespaceScanner()
    initial_fds = _open_fd_count()
    ensure_cancelled = False

    async def slow_ensure() -> asyncio.subprocess.Process:
        nonlocal ensure_cancelled
        try:
            await asyncio.sleep(0.2)
        except asyncio.CancelledError:
            ensure_cancelled = True
            raise
        raise AssertionError("slow startup should have been cancelled")

    monkeypatch.setattr(scanner, "_ensure_process", slow_ensure)
    started = asyncio.get_running_loop().time()
    assert await scanner.wait_gone(1, 0.01) is False
    elapsed = asyncio.get_running_loop().time() - started

    assert elapsed < _TIMEOUT_UPPER_BOUND_SECONDS
    assert ensure_cancelled
    assert scanner._process is None
    assert not any("slow_ensure" in repr(task.get_coro()) for task in asyncio.all_tasks())
    assert not any("ensure_process" in repr(task.get_coro()) for task in asyncio.all_tasks())
    assert _open_fd_count() == initial_fds


@pytest.mark.asyncio
async def test_namespace_scanner_cancel_reaps_and_restarts(tmp_path: Path) -> None:
    initial_fds = _open_fd_count()
    marker = tmp_path / "restart-scanner.txt"
    command = (
        sys.executable,
        "-I",
        "-c",
        "import os,sys,time\nfrom pathlib import Path\n"
        f"p=Path({str(marker)!r})\n"
        "attempt=int(p.read_text().split()[0]) + 1 if p.exists() else 1\n"
        "tmp = Path(str(p) + '.tmp')\n"
        "tmp.write_text(f'{attempt} {os.getpid()}')\n"
        "tmp.replace(p)\n"
        "while line := sys.stdin.buffer.readline():\n"
        " if attempt == 1: time.sleep(30)\n"
        " sys.stdout.buffer.write(b'gone\\n')\n"
        " sys.stdout.buffer.flush()\n",
    )
    scanner = namespace_scan.NamespaceScanner(command)
    pending = asyncio.create_task(scanner.wait_gone(1, 30))
    marker_pid: int | None = None
    for _ in range(200):
        process = scanner._process
        if process is not None:
            with contextlib.suppress(FileNotFoundError, IndexError, ValueError):
                marker_pid = int(marker.read_text().split()[1])
            if marker_pid == process.pid:
                break
        await asyncio.sleep(0.001)
    first_process = scanner._process
    assert first_process is not None
    first_pid = first_process.pid
    assert marker_pid == first_pid
    assert first_process.stdin is not None

    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert first_process.returncode is not None
    assert first_process.stdin.is_closing()
    assert not _process_exists(first_pid)
    assert scanner._process is None
    assert _open_fd_count() == initial_fds

    assert await scanner.wait_gone(2, 1)
    second_process = scanner._process
    assert second_process is not None
    second_pid = second_process.pid
    assert second_pid != first_pid
    assert int(marker.read_text().split()[0]) == _EXPECTED_RESTART_ATTEMPT
    await scanner.close()
    assert not _process_exists(second_pid)
    assert _open_fd_count() == initial_fds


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
    await scanner._terminate_locked()
    assert scanner._process is None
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
