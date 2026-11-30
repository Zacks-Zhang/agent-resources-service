from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass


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
