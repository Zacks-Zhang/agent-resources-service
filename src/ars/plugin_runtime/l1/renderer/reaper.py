from __future__ import annotations

import platform
from dataclasses import dataclass
from pathlib import Path

KNOWN_PID1_REAPERS = frozenset(
    {
        "catatonit",
        "docker-init",
        "dumb-init",
        "init",
        "runit",
        "runsvdir",
        "s6-svscan",
        "systemd",
        "tini",
    }
)


@dataclass(frozen=True, slots=True)
class Pid1ReaperCapability:
    required: bool
    ready: bool
    pid1_comm: str
    matched_reaper: str | None

    def as_dict(self) -> dict[str, object]:
        return {
            "required": self.required,
            "ready": self.ready,
            "pid1_comm": self.pid1_comm,
            "matched_reaper": self.matched_reaper,
        }


def known_pid1_reaper(comm: str, argv0: str) -> str | None:
    comm_name = comm.strip().lower()
    if comm_name in KNOWN_PID1_REAPERS:
        return comm_name
    executable = Path(argv0).name.lower()
    if executable in KNOWN_PID1_REAPERS:
        return executable
    return None


def _read_pid1_identity() -> tuple[str, str]:
    try:
        comm = Path("/proc/1/comm").read_text().strip()
    except OSError:
        comm = ""
    try:
        raw = Path("/proc/1/cmdline").read_bytes()
    except OSError:
        raw = b""
    argv0 = raw.split(b"\0", 1)[0].decode("utf-8", errors="replace")
    return comm, argv0


def detect_pid1_reaper() -> Pid1ReaperCapability:
    required = platform.system() == "Linux"
    if not required:
        return Pid1ReaperCapability(
            required=False,
            ready=True,
            pid1_comm="",
            matched_reaper=None,
        )
    comm, argv0 = _read_pid1_identity()
    matched = known_pid1_reaper(comm, argv0)
    return Pid1ReaperCapability(
        required=True,
        ready=matched is not None,
        pid1_comm=comm,
        matched_reaper=matched,
    )
