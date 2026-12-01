from __future__ import annotations

import struct
from dataclasses import replace
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import identity_monitor, reaper

_EXPECTED_LIFETIME_WRITE = 11
_EXPECTED_LISTEN_BACKLOG = 8


def _capability() -> reaper.Pid1ReaperCapability:
    return reaper.Pid1ReaperCapability(
        True,
        True,
        "docker-init",
        "docker-init",
        "/usr/sbin/docker-init",
        10,
        20,
        0o100755,
        0,
        30,
        40,
        "proc",
        readiness_nonce="0" * 32,
        monitor_socket_name=identity_monitor.socket_name("0" * 32),
    )


class _Conn:
    def __init__(self, uid: int, request: bytes | Exception) -> None:
        self.uid = uid
        self.request = request
        self.sent: list[bytes] = []

    def __enter__(self) -> _Conn:
        return self

    def __exit__(self, *args: object) -> None:
        del args

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def getsockopt(self, *args: object) -> bytes:
        del args
        return struct.pack("3i", 1, self.uid, self.uid)

    def recv(self, size: int) -> bytes:
        del size
        if isinstance(self.request, Exception):
            raise self.request
        return self.request

    def sendall(self, value: bytes) -> None:
        self.sent.append(value)


class _Server:
    def __init__(self, connections: list[_Conn], *, accept_error: bool = False) -> None:
        self.connections = iter(connections)
        self.accept_error = accept_error

    def accept(self) -> tuple[_Conn, None]:
        if self.accept_error:
            raise OSError("accept failed")
        return next(self.connections), None


def test_serve_authenticates_reports_change_and_survives_connection_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wrong_uid = _Conn(1001, b"R")
    wrong_cmd = _Conn(1000, b"X")
    accepted = _Conn(1000, b"R")
    changed = _Conn(1000, b"R")
    broken = _Conn(1000, OSError("connection reset"))
    server = _Server([wrong_uid, wrong_cmd, accepted, changed, broken])
    selections = iter((([server], [], []),) * 5 + (([55], [], []),))
    base = _capability()
    currents = iter((base, replace(base, inode=99)))
    closed: list[int] = []
    writes: list[tuple[int, bytes]] = []
    monkeypatch.setattr(identity_monitor.select, "select", lambda *args: next(selections))
    monkeypatch.setattr(identity_monitor, "detect_pid1_reaper", lambda: next(currents))
    monkeypatch.setattr(identity_monitor.os, "open", lambda *args: 0)
    monkeypatch.setattr(identity_monitor.os, "dup2", lambda *args: None)
    monkeypatch.setattr(identity_monitor.os, "read", lambda *args: b"")
    monkeypatch.setattr(identity_monitor.os, "write", lambda fd, value: writes.append((fd, value)))
    monkeypatch.setattr(identity_monitor.os, "close", closed.append)

    identity_monitor._serve(
        cast(Any, server),
        55,
        77,
        identity_monitor._MonitorPolicy(base, b"ok", 1000),
    )

    assert wrong_uid.sent == wrong_cmd.sent == broken.sent == []
    assert accepted.sent == [b"ok"]
    assert changed.sent == [b"UNAVAILABLE\n"]
    assert writes == [(77, b"1")]
    assert closed == [77]


def test_serve_handles_select_and_accept_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = _capability()
    monkeypatch.setattr(identity_monitor.os, "open", lambda *args: 3)
    monkeypatch.setattr(identity_monitor.os, "dup2", lambda *args: None)
    monkeypatch.setattr(identity_monitor.os, "write", lambda *args: 1)
    monkeypatch.setattr(identity_monitor.os, "close", lambda *args: None)
    monkeypatch.setattr(
        identity_monitor.select,
        "select",
        lambda *args: (_ for _ in ()).throw(OSError("select failed")),
    )
    policy = identity_monitor._MonitorPolicy(base, b"ok", 1000)
    identity_monitor._serve(cast(Any, _Server([])), 55, 77, policy)

    server = _Server([], accept_error=True)
    selections = iter((([server], [], []), ([55], [], [])))
    monkeypatch.setattr(identity_monitor.select, "select", lambda *args: next(selections))
    monkeypatch.setattr(identity_monitor.os, "read", lambda *args: b"")
    identity_monitor._serve(cast(Any, server), 55, 77, policy)

    selections = iter((([55], [], []), ([55], [], [])))
    monkeypatch.setattr(identity_monitor.select, "select", lambda *args: next(selections))
    reads = iter((b"x", b""))
    monkeypatch.setattr(identity_monitor.os, "read", lambda *args: next(reads))
    identity_monitor._serve(cast(Any, server), 55, 77, policy)


class _ServerForStart:
    def __init__(self) -> None:
        self.address: str | None = None
        self.closed = False

    def bind(self, address: str) -> None:
        self.address = address

    def listen(self, backlog: int) -> None:
        self.backlog = backlog

    def close(self) -> None:
        self.closed = True


def test_start_monitor_parent_detaches_only_after_readiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _ServerForStart()
    pipes = iter(((10, 11), (12, 13)))
    closed: list[int] = []
    inheritable: list[tuple[int, bool]] = []
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: server)
    monkeypatch.setattr(identity_monitor.os, "pipe", lambda: next(pipes))
    monkeypatch.setattr(identity_monitor.os, "fork", lambda: 1234)
    monkeypatch.setattr(identity_monitor.os, "waitpid", lambda pid, options: (pid, 0))
    monkeypatch.setattr(
        identity_monitor.select,
        "select",
        lambda read, write, error, timeout: ([12], write, error),
    )
    monkeypatch.setattr(identity_monitor.os, "read", lambda fd, size: b"1")
    monkeypatch.setattr(
        identity_monitor.os,
        "set_inheritable",
        lambda fd, value: inheritable.append((fd, value)),
    )
    monkeypatch.setattr(identity_monitor.os, "close", closed.append)

    lifetime_write = identity_monitor.start_monitor(
        _capability(),
        b"payload",
        "monitor",
        allowed_uid=1000,
        identity_fd=9,
    )

    assert lifetime_write == _EXPECTED_LIFETIME_WRITE
    assert server.address == "\0monitor"
    assert server.backlog == _EXPECTED_LISTEN_BACKLOG
    assert server.closed
    assert closed == [10, 13, 12]
    assert inheritable == [(11, True)]


@pytest.mark.parametrize(
    ("status", "readable", "ready"),
    [(0x100, [12], b"1"), (0, [], b""), (0, [12], b"")],
)
def test_start_monitor_fails_closed_without_detached_readiness(
    status: int,
    readable: list[int],
    ready: bytes,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _ServerForStart()
    pipes = iter(((10, 11), (12, 13)))
    closed: list[int] = []
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: server)
    monkeypatch.setattr(identity_monitor.os, "pipe", lambda: next(pipes))
    monkeypatch.setattr(identity_monitor.os, "fork", lambda: 1234)
    monkeypatch.setattr(identity_monitor.os, "waitpid", lambda pid, options: (pid, status))
    monkeypatch.setattr(
        identity_monitor.select,
        "select",
        lambda *args: (readable, [], []),
    )
    monkeypatch.setattr(identity_monitor.os, "read", lambda fd, size: ready)
    monkeypatch.setattr(identity_monitor.os, "close", closed.append)

    with pytest.raises(RuntimeError, match="identity monitor"):
        identity_monitor.start_monitor(
            _capability(),
            b"payload",
            "monitor",
            allowed_uid=1000,
            identity_fd=9,
        )

    assert closed == [10, 13, 12, 11]


class _Exit(Exception):
    def __init__(self, code: int) -> None:
        self.code = code


def test_start_monitor_first_child_detaches_without_serving(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _ServerForStart()
    pipes = iter(((10, 11), (12, 13)))
    forks = iter((0, 99))
    closed: list[int] = []
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: server)
    monkeypatch.setattr(identity_monitor.os, "pipe", lambda: next(pipes))
    monkeypatch.setattr(identity_monitor.os, "fork", lambda: next(forks))
    monkeypatch.setattr(identity_monitor.os, "setsid", lambda: None)
    monkeypatch.setattr(identity_monitor.os, "close", closed.append)
    monkeypatch.setattr(
        identity_monitor.os,
        "_exit",
        lambda code: (_ for _ in ()).throw(_Exit(code)),
    )

    def unexpected_serve(*args: object) -> None:
        del args
        raise AssertionError("must not serve")

    monkeypatch.setattr(identity_monitor, "_serve", unexpected_serve)

    with pytest.raises(_Exit) as exited:
        identity_monitor.start_monitor(
            _capability(),
            b"payload",
            "monitor",
            allowed_uid=1000,
            identity_fd=9,
        )

    assert exited.value.code == 0
    assert closed == [11, 12, 9]


def test_start_monitor_grandchild_serves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _ServerForStart()
    pipes = iter(((10, 11), (12, 13)))
    forks = iter((0, 0))
    served: list[tuple[object, ...]] = []
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: server)
    monkeypatch.setattr(identity_monitor.os, "pipe", lambda: next(pipes))
    monkeypatch.setattr(identity_monitor.os, "fork", lambda: next(forks))
    monkeypatch.setattr(identity_monitor.os, "setsid", lambda: None)
    monkeypatch.setattr(identity_monitor.os, "close", lambda fd: None)
    monkeypatch.setattr(
        identity_monitor.os,
        "_exit",
        lambda code: (_ for _ in ()).throw(_Exit(code)),
    )
    monkeypatch.setattr(identity_monitor, "_serve", lambda *args: served.append(args))

    with pytest.raises(_Exit) as exited:
        identity_monitor.start_monitor(
            _capability(),
            b"payload",
            "monitor",
            allowed_uid=1000,
            identity_fd=9,
        )

    assert exited.value.code == 0
    assert served == [
        (
            server,
            10,
            13,
            identity_monitor._MonitorPolicy(_capability(), b"payload", 1000),
        )
    ]
