from __future__ import annotations

import ctypes
import errno
import resource
from dataclasses import replace
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import RendererLimits, sandbox

MIN_SECCOMP_INSTRUCTIONS = 10


class _FakeLibc:
    def __init__(self, *, set_result: int = 0, get_result: int = 0) -> None:
        self.set_result = set_result
        self.get_result = get_result
        self.calls: list[tuple[Any, ...]] = []

    def prctl(self, option: int, *args: Any) -> int:
        self.calls.append((option, *args))
        if option == sandbox._PR_GET_NO_NEW_PRIVS:
            return 1 if self.get_result == 0 else self.get_result
        if option == sandbox._PR_SET_SECCOMP:
            return self.set_result
        return self.set_result


def test_capability_detection_reports_only_implemented_controls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sandbox.platform, "machine", lambda: "aarch64")
    capabilities = sandbox.detect_sandbox_capabilities()
    assert capabilities.rlimits
    assert capabilities.no_new_privs
    assert capabilities.seccomp
    assert capabilities.network_isolation
    assert not capabilities.private_tmp
    assert not capabilities.read_only_root
    assert capabilities.as_dict()["platform"] == "Linux"
    monkeypatch.setattr(sandbox.platform, "machine", lambda: "mips")
    assert not sandbox._supports_seccomp()


def test_resource_limits_lower_infinite_and_finite_hard_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    get_values = iter(
        [
            (resource.RLIM_INFINITY, resource.RLIM_INFINITY),
            (100, 50),
            (16, 16),
            (resource.RLIM_INFINITY, resource.RLIM_INFINITY),
        ]
    )
    set_values: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(sandbox.resource, "getrlimit", lambda kind: next(get_values))
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        lambda kind, values: set_values.append((kind, values)),
    )
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    sandbox.apply_resource_limits(RendererLimits(cpu_seconds=1, file_bytes=100, open_files=16))
    assert set_values[0] == (resource.RLIMIT_CPU, (1, 2))
    assert set_values[1] == (resource.RLIMIT_FSIZE, (50, 50))
    assert set_values[3] == (
        resource.RLIMIT_AS,
        (128 * 1024 * 1024, 128 * 1024 * 1024),
    )
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        sandbox.resource,
        "getrlimit",
        lambda kind: (resource.RLIM_INFINITY, resource.RLIM_INFINITY),
    )
    before = len(set_values)
    sandbox.apply_resource_limits(RendererLimits())
    assert len(set_values) == before + 3


def test_libc_and_no_new_privileges_success_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Darwin")
    assert sandbox._libc() is None
    assert not sandbox.apply_no_new_privs()

    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    libc = _FakeLibc()
    monkeypatch.setattr(sandbox, "_libc", lambda: libc)
    assert sandbox.apply_no_new_privs()

    failed = _FakeLibc(set_result=-1)
    monkeypatch.setattr(sandbox, "_libc", lambda: failed)
    assert not sandbox.apply_no_new_privs()

    get_failed = _FakeLibc(get_result=-1)
    monkeypatch.setattr(sandbox, "_libc", lambda: get_failed)
    assert not sandbox.apply_no_new_privs()


@pytest.mark.parametrize("machine,audit_arch", [("aarch64", 0xC00000B7), ("x86_64", 0xC000003E)])
def test_syscall_table_covers_supported_arches(
    machine: str, audit_arch: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox.platform, "machine", lambda: machine)
    selected_arch, calls = sandbox._syscalls()
    assert selected_arch == audit_arch
    assert "socket" in calls
    assert "clone" in calls
    assert "execve" in calls
    assert "openat" in calls


def test_syscall_table_rejects_unsupported_architecture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox.platform, "machine", lambda: "riscv64")
    with pytest.raises(OSError) as error:
        sandbox._syscalls()
    assert error.value.errno == errno.ENOTSUP


def test_seccomp_filter_construction_and_platform_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox, "_supports_seccomp", lambda: False)
    assert not sandbox.apply_seccomp_filter()

    monkeypatch.setattr(sandbox, "_supports_seccomp", lambda: True)
    monkeypatch.setattr(sandbox, "_libc", lambda: None)
    assert not sandbox.apply_seccomp_filter()

    allowed = _FakeLibc()
    monkeypatch.setattr(sandbox, "_libc", lambda: allowed)
    monkeypatch.setattr(sandbox.platform, "machine", lambda: "aarch64")
    assert sandbox.apply_seccomp_filter()
    program = allowed.calls[-1][2]
    compiled = ctypes.cast(program, ctypes.POINTER(sandbox._SockFprog)).contents
    assert compiled.len > MIN_SECCOMP_INSTRUCTIONS

    denied = _FakeLibc(set_result=-1)
    monkeypatch.setattr(sandbox, "_libc", lambda: denied)
    assert not sandbox.apply_seccomp_filter()


def test_initializer_combines_real_control_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = sandbox.SandboxCapabilities(
        platform="Linux",
        machine="aarch64",
        rlimits=True,
        address_space_limit=True,
        cpu_limit=True,
        no_new_privs=False,
        seccomp=False,
        private_tmp=False,
        read_only_root=False,
        network_isolation=False,
        process_isolation=False,
        file_open_after_init_blocked=False,
        pid1_reaper=True,
    )
    monkeypatch.setattr(
        sandbox,
        "detect_sandbox_capabilities",
        lambda **kwargs: base,
    )
    monkeypatch.setattr(sandbox, "apply_resource_limits", lambda limits: None)
    monkeypatch.setattr(sandbox, "apply_no_new_privs", lambda: True)
    monkeypatch.setattr(sandbox, "apply_seccomp_filter", lambda: True)

    def unexpected_pid1_probe() -> None:
        raise AssertionError("sandbox initializer must reuse detected capability")

    monkeypatch.setattr(sandbox, "detect_pid1_reaper", unexpected_pid1_probe)
    result = sandbox.initialize_worker_sandbox(RendererLimits())
    assert result.no_new_privs
    assert result.seccomp
    assert result.network_isolation
    assert result.pid1_reaper


def test_worker_execution_namespace_cannot_be_replaced_by_host_pid1_readiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sandbox, "execution_namespace_ready", lambda: False)
    host_capability = sandbox.detect_pid1_reaper()
    monkeypatch.setattr(sandbox, "detect_pid1_reaper", lambda: replace(host_capability, ready=True))

    report_capability = sandbox.detect_sandbox_capabilities()
    worker_capability = sandbox.detect_sandbox_capabilities(
        require_execution_namespace=True,
    )

    assert report_capability.pid1_reaper
    assert not worker_capability.pid1_reaper


def test_worker_execution_namespace_does_not_probe_host_pid1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sandbox, "execution_namespace_ready", lambda: True)
    detector_calls: list[None] = []

    def unexpected_host_probe() -> None:
        detector_calls.append(None)
        raise AssertionError("worker namespace path must not probe host PID1")

    monkeypatch.setattr(sandbox, "detect_pid1_reaper", unexpected_host_probe)
    monkeypatch.setattr(sandbox, "apply_resource_limits", lambda limits: None)
    monkeypatch.setattr(sandbox, "apply_no_new_privs", lambda: True)
    monkeypatch.setattr(sandbox, "apply_seccomp_filter", lambda: True)

    capability = sandbox.initialize_worker_sandbox(
        RendererLimits(),
        require_execution_namespace=True,
    )

    assert capability.pid1_reaper
    assert detector_calls == []


def test_production_ready_requires_every_linux_control() -> None:
    base = sandbox.SandboxCapabilities(
        platform="Linux",
        machine="aarch64",
        rlimits=True,
        address_space_limit=True,
        cpu_limit=True,
        no_new_privs=True,
        seccomp=True,
        private_tmp=False,
        read_only_root=False,
        network_isolation=True,
        process_isolation=True,
        file_open_after_init_blocked=True,
        pid1_reaper=True,
    )
    assert base.production_ready
    assert not replace(base, seccomp=False).production_ready


def test_cpu_limit_preserves_an_inherited_hard_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    applied: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(sandbox.resource, "getrlimit", lambda kind: (1, 1))
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        lambda kind, values: applied.append((kind, values)),
    )
    sandbox._set_cpu_limit(1)
    assert applied == [(resource.RLIMIT_CPU, (1, 1))]
