from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProbeResult:
    returncode: int
    timed_out: bool
    stdout: bytes = b""
    stderr: bytes = b""

    @property
    def terminated_or_rejected(self) -> bool:
        return self.timed_out or self.returncode != 0

    @property
    def resource_error(self) -> str | None:
        for line in self.stdout.splitlines():
            try:
                value = json.loads(line)
            except (UnicodeError, ValueError):
                continue
            if value.get("event") == "error" and value.get("code") == "resource_exhausted":
                return str(value.get("cause", ""))
        return None


@dataclass(frozen=True)
class LinuxSandboxReport:
    cpu_limit_seconds: int
    address_space_bytes: int
    open_files: int
    no_new_privs: bool
    seccomp: bool
    network_blocked: bool
    subprocess_blocked: bool
    file_open_blocked: bool
    pid1_reaper: bool


def run_sandbox_probe(resource: str) -> ProbeResult:
    if os.uname().sysname != "Linux":
        raise RuntimeError("sandbox probes require Linux")
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "ars.plugin_runtime.l1.renderer.worker",
                "--self-test",
                resource,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        return ProbeResult(returncode=-1, timed_out=True)
    return ProbeResult(
        returncode=completed.returncode,
        timed_out=False,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def inspect_linux_sandbox() -> LinuxSandboxReport:
    if os.uname().sysname != "Linux":
        raise RuntimeError("sandbox inspection requires Linux")
    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "ars.plugin_runtime.l1.renderer.worker",
            "--sandbox-report",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=5,
        check=True,
        start_new_session=True,
    )
    report = json.loads(completed.stdout)
    capabilities = report["capabilities"]
    return LinuxSandboxReport(
        cpu_limit_seconds=report["cpu_limit_seconds"],
        address_space_bytes=report["address_space_bytes"],
        open_files=report["open_files"],
        no_new_privs=bool(capabilities["no_new_privs"]),
        seccomp=bool(capabilities["seccomp"]),
        network_blocked=bool(report["network_blocked"]),
        subprocess_blocked=bool(report["subprocess_blocked"]),
        file_open_blocked=bool(report["file_open_blocked"]),
        pid1_reaper=bool(capabilities["pid1_reaper"]),
    )


_NONROOT_LAUNCHER_PROBE = r"""
import asyncio
import json
import os

from ars.plugin_runtime.l1.renderer import L1Renderer
from ars.plugin_runtime.l1.renderer.reaper import detect_pid1_reaper

def children():
    path = f"/proc/{os.getpid()}/task/{os.getpid()}/children"
    return sorted(int(value) for value in open(path).read().split())

async def main():
    before = children()
    capability = detect_pid1_reaper()
    renderer = L1Renderer(
        _worker_command=(
            os.sys.executable,
            "-c",
            "import sys; sys.path.insert(0, __SOURCE_ROOT__); "
            "from ars.plugin_runtime.l1.renderer import worker; "
            "raise SystemExit(worker.main())",
        )
    )
    try:
        result = await renderer.parse_yaml("value: nonroot\n")
        error = None
    finally:
        await renderer.close()
    print(json.dumps({
        "uid": os.getuid(),
        "gid": os.getgid(),
        "groups": os.getgroups(),
        "capability": capability.as_dict(),
        "result": result,
        "error": error,
        "children_before": before,
        "children_after": children(),
    }, sort_keys=True, separators=(",", ":")))

asyncio.run(main())
"""


def run_nonroot_launcher_probe(*, uid: int = 1000, gid: int = 1000) -> dict[str, object]:
    if os.uname().sysname != "Linux":
        raise RuntimeError("trusted launcher probe requires Linux")
    source_root = Path(__file__).resolve().parents[3] / "src"
    probe = _NONROOT_LAUNCHER_PROBE.replace("__SOURCE_ROOT__", repr(str(source_root)))
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "ars.plugin_runtime.l1.renderer.launcher",
            "--uid",
            str(uid),
            "--gid",
            str(gid),
            "--",
            sys.executable,
            "-c",
            probe,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
        check=True,
    )
    value = json.loads(completed.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("trusted launcher probe returned a non-object result")
    return value
