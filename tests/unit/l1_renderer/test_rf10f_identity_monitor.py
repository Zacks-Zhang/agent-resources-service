from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from ars.plugin_runtime.l1.renderer import identity_monitor, reaper

_NONCE = "0" * 32
_SOCKET_NAME = identity_monitor.socket_name(_NONCE)
_ALLOWED_UID = 1000


def _capability() -> reaper.Pid1ReaperCapability:
    return reaper.Pid1ReaperCapability(
        required=True,
        ready=True,
        pid1_comm="docker-init",
        matched_reaper="docker-init",
        executable_path="/usr/sbin/docker-init",
        device=10,
        inode=20,
        mode=0o100755,
        uid=0,
        pid_namespace_inode=30,
        pid1_starttime=40,
        source="proc",
        readiness_nonce=_NONCE,
        monitor_socket_name=_SOCKET_NAME,
    )


class _FakeClientSocket:
    def __init__(self, *, peer_uid: int = 0, response: bytes = b"{}\n") -> None:
        self.peer_uid = peer_uid
        self.response = response
        self.connected: str | None = None
        self.sent = b""
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def connect(self, address: str) -> None:
        self.connected = address

    def getsockopt(self, level: int, option: int, size: int) -> bytes:
        return struct.pack("3i", 123, self.peer_uid, 456)

    def sendall(self, value: bytes) -> None:
        self.sent += value

    def recv(self, size: int) -> bytes:
        chunk = self.response[:size]
        self.response = self.response[size:]
        return chunk

    def close(self) -> None:
        self.closed = True


def test_rf10f_monitor_query_validates_root_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClientSocket()
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: client)

    assert identity_monitor.query(_SOCKET_NAME) == b"{}\n"
    assert client.connected == f"\0{_SOCKET_NAME}"
    assert client.sent == b"R"
    assert client.closed


@pytest.mark.parametrize(
    ("peer_uid", "response", "error"), [(1000, b"{}\n", PermissionError), (0, b"", ValueError)]
)
def test_rf10f_monitor_query_fails_closed(
    peer_uid: int,
    response: bytes,
    error: type[Exception],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeClientSocket(peer_uid=peer_uid, response=response)
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: client)
    with pytest.raises(error):
        identity_monitor.query(_SOCKET_NAME)
    assert client.closed


def test_rf10f_monitor_query_rejects_oversized_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClientSocket(response=b"x" * 4097)
    monkeypatch.setattr(identity_monitor.socket, "socket", lambda *args: client)

    with pytest.raises(ValueError, match="invalid frame"):
        identity_monitor.query(_SOCKET_NAME)
    assert client.closed


def test_rf10f_monitor_rejects_changed_pid1():
    expected = _capability()
    changed = replace(expected, inode=99)
    stopped = replace(expected, ready=False)
    assert identity_monitor.response_for(expected, expected, b"ok") == b"ok"
    expected_unavailable = b"UNAVAILABLE" + bytes([10])
    assert identity_monitor.response_for(changed, expected, b"ok") == expected_unavailable
    assert identity_monitor.response_for(stopped, expected, b"ok") == expected_unavailable
