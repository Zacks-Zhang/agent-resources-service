from __future__ import annotations

import errno
import io
import runpy
import signal
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import worker
from ars.plugin_runtime.l1.renderer.limits import RendererLimits
from ars.plugin_runtime.l1.renderer.protocol import encode_request

FAILURE_EXIT = 2


@pytest.mark.parametrize(
    ("name", "helper"),
    [
        ("hang", "_sleep_until_limited"),
        ("cpu", "_consume_cpu_until_limited"),
        ("memory", "_consume_memory_until_limited"),
        ("crash", "_crash_self"),
    ],
)
def test_self_test_dispatch_reaches_external_probe(
    name: str, helper: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits: object(),
    )
    monkeypatch.setattr(
        f"ars.plugin_runtime.l1.renderer.worker.{helper}",
        lambda: calls.append(name),
    )
    assert worker._self_test(name) == 0
    assert calls == [name]


def test_self_test_unknown_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits: object(),
    )
    assert worker._self_test("unknown") == FAILURE_EXIT


def test_serve_once_general_os_error_is_sanitized(
    monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits: object(),
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._handle",
        lambda operation, payload, limits: (_ for _ in ()).throw(OSError(errno.EIO, "private")),
    )
    frame = encode_request("compile", {"source": "x"}, RendererLimits())
    assert worker._serve_once(frame) == FAILURE_EXIT
    output = capsysbinary.readouterr().out.decode()
    assert "worker_crashed" in output
    assert "private" not in output


def test_external_probe_helpers_have_direct_side_effects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(worker.time, "sleep", lambda seconds: None)
    worker._sleep_until_limited()

    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(worker.os, "kill", lambda pid, signum: killed.append((pid, signum)))
    worker._crash_self()
    assert killed == [(worker.os.getpid(), signal.SIGKILL)]


def test_cpu_and_memory_probe_loops_execute_one_bounded_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cpu_steps = iter([True, False])
    monkeypatch.setattr(worker, "_cpu_probe_iteration", lambda: next(cpu_steps, False))
    worker._consume_cpu_until_limited()

    memory_steps = iter([True, False])
    monkeypatch.setattr(worker, "_memory_probe_iteration", lambda: next(memory_steps, False))
    monkeypatch.setattr(worker.statistics, "mean", lambda values: 1)
    worker._consume_memory_until_limited()
    monkeypatch.undo()
    assert worker._cpu_probe_iteration()
    assert worker._memory_probe_iteration()


def test_worker_module_entrypoint_runs_through_guarded_main(
    monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    frame = encode_request("parse_yaml", {"source": "ok: true\n"}, RendererLimits())
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.sandbox.initialize_worker_sandbox",
        lambda limits: object(),
    )
    monkeypatch.setattr(worker.signal, "signal", lambda signum, handler: None)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(frame)), raising=False)
    monkeypatch.setattr(sys, "argv", ["ars-l1-renderer-worker"])
    with pytest.raises(SystemExit) as exit_error:
        runpy.run_module("ars.plugin_runtime.l1.renderer.worker", run_name="__main__")
    assert exit_error.value.code == 0
    assert '"ok":true' in capsysbinary.readouterr().out.decode()
