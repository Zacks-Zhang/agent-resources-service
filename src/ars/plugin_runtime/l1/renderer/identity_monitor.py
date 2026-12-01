from __future__ import annotations

import os
import select
import socket
import struct
from dataclasses import dataclass

from .reaper import PID1_IDENTITY_FD_ENV, Pid1ReaperCapability, detect_pid1_reaper

_MAX_RESPONSE_BYTES = 4096
_SOCKET_MONITOR_PREFIX = "ars-l1-pid1-monitor-"
_SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
_READY_TIMEOUT_SECONDS = 1.0
_CONNECTION_TIMEOUT_SECONDS = 1.0
_FIRST_UNMANAGED_FD = 3


@dataclass(frozen=True, slots=True)
class _MonitorPolicy:
    expected: Pid1ReaperCapability
    payload: bytes
    allowed_uid: int


def socket_name(nonce: str) -> str:
    return f"{_SOCKET_MONITOR_PREFIX}{nonce}"


def _peer_uid(connection: socket.socket) -> int:
    credentials = connection.getsockopt(
        socket.SOL_SOCKET,
        _SO_PEERCRED,
        struct.calcsize("3i"),
    )
    _pid, uid, _gid = struct.unpack("3i", credentials)
    return uid


def response_for(
    current: Pid1ReaperCapability,
    expected: Pid1ReaperCapability,
    payload: bytes,
) -> bytes:
    if current.ready and current.executable_identity == expected.executable_identity:
        return payload
    return b"UNAVAILABLE\n"


def query(name: str, *, timeout_seconds: float = 1.0) -> bytes:
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout_seconds)
        connection.connect(f"\0{name}")
        if _peer_uid(connection) != 0:
            raise PermissionError("PID1 identity monitor peer is not root")
        connection.sendall(b"R")
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_RESPONSE_BYTES:
            chunk = connection.recv(min(1024, _MAX_RESPONSE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"\n" in chunk:
                break
        payload = b"".join(chunks)
        if not payload or len(payload) > _MAX_RESPONSE_BYTES or not payload.endswith(b"\n"):
            raise ValueError("PID1 identity monitor returned an invalid frame")
        return payload
    finally:
        connection.close()


def _serve(
    server: socket.socket,
    lifetime: int,
    ready_fd: int,
    policy: _MonitorPolicy,
) -> None:
    os.environ.pop(PID1_IDENTITY_FD_ENV, None)
    null_fd = os.open(os.devnull, os.O_RDWR)
    try:
        for target in (0, 1, 2):
            os.dup2(null_fd, target)
    finally:
        if null_fd >= _FIRST_UNMANAGED_FD:
            os.close(null_fd)
    os.write(ready_fd, b"1")
    os.close(ready_fd)
    while True:
        try:
            readable, _, _ = select.select([server, lifetime], [], [])
        except OSError:
            return
        if lifetime in readable and os.read(lifetime, 1) == b"":
            return
        if server not in readable:
            continue
        try:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(_CONNECTION_TIMEOUT_SECONDS)
                if _peer_uid(connection) != policy.allowed_uid:
                    continue
                if connection.recv(1) != b"R":
                    continue
                current = detect_pid1_reaper()
                response = response_for(current, policy.expected, policy.payload)
                connection.sendall(response)
        except OSError:
            continue


def start_monitor(
    expected: Pid1ReaperCapability,
    payload: bytes,
    name: str,
    *,
    allowed_uid: int,
    identity_fd: int,
) -> int:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(f"\0{name}")
    server.listen(8)
    lifetime_read, lifetime_write = os.pipe()
    ready_read, ready_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(lifetime_write)
            os.close(ready_read)
            os.close(identity_fd)
            os.setsid()
            grandchild = os.fork()
            if grandchild > 0:
                os._exit(0)
            _serve(
                server,
                lifetime_read,
                ready_write,
                _MonitorPolicy(expected, payload, allowed_uid),
            )
        finally:
            os._exit(0)
    server.close()
    os.close(lifetime_read)
    os.close(ready_write)
    ready = False
    try:
        _, status = os.waitpid(pid, 0)
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise RuntimeError("PID1 identity monitor could not detach")
        readable, _, _ = select.select([ready_read], [], [], _READY_TIMEOUT_SECONDS)
        if ready_read not in readable or os.read(ready_read, 2) != b"1":
            raise RuntimeError("PID1 identity monitor did not become ready")
        os.set_inheritable(lifetime_write, True)
        ready = True
        return lifetime_write
    finally:
        os.close(ready_read)
        if not ready:
            os.close(lifetime_write)
