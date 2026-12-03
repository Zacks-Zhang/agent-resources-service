from __future__ import annotations

import asyncio
import errno
import io
import json
import resource
import signal
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer.models import template_digest
from ars.plugin_runtime.l1.renderer.request import RendererRequest, write_request
from ars.plugin_runtime.l1.renderer.sandbox import SandboxCapabilities
from ars.plugin_runtime.l1.renderer.worker import (
    _blocked,
    _cpu_limit_exceeded,
    _get_limit,
    _handle,
    _install_cpu_limit_handler,
    _sandbox_report,
    _self_test,
    _serve_once,
    _write_error,
    main,
)

FAILURE_EXIT = 2
SANDBOX_REPORT_EXIT = 11
SELF_TEST_EXIT = 12
FINITE_LIMIT = 3
RESOURCE_EXIT = 124


class _MemoryWriter:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def write(self, data: bytes, /) -> None:
        self.buffer.write(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


def _request_stream(
    request: RendererRequest,
    limits: RendererLimits | None = None,
) -> io.BytesIO:
    selected = limits or RendererLimits()
    writer = _MemoryWriter()
    asyncio.run(write_request(writer, request, selected))
    writer.buffer.seek(0)
    return writer.buffer


def _capabilities(*, seccomp: bool = True) -> SandboxCapabilities:
    return SandboxCapabilities(
        platform="Linux",
        machine="aarch64",
        rlimits=True,
        address_space_limit=True,
        cpu_limit=True,
        no_new_privs=seccomp,
        seccomp=seccomp,
        private_tmp=False,
        read_only_root=False,
        network_isolation=seccomp,
        process_isolation=seccomp,
        file_open_after_init_blocked=seccomp,
        pid1_reaper=True,
    )


def test_worker_handle_emits_parse_compile_and_streamed_render(capsysbinary: Any) -> None:
    limits = RendererLimits()
    _handle(RendererRequest("parse_yaml", source="value: ok\n"), limits)
    source = "{{ value }}"
    _handle(RendererRequest("compile", source=source), limits)
    _handle(
        RendererRequest(
            "render",
            source=source,
            digest=template_digest(source),
            input_value={"value": "yes"},
        ),
        limits,
    )
    frames = [json.loads(line) for line in capsysbinary.readouterr().out.splitlines()]
    assert frames[0] == {"event": "result", "value": {"value": "ok"}}
    assert frames[1]["value"]["digest"] == template_digest(source)
    assert frames[2:] == [
        {"event": "start"},
        {"event": "chunk", "data": "yes"},
        {"event": "end"},
    ]


def test_worker_handle_enforces_cumulative_output_budget(capsysbinary: Any) -> None:
    source = "{{ first }}{{ second }}"
    with pytest.raises(RendererError) as error:
        _handle(
            RendererRequest(
                "render",
                source=source,
                digest=template_digest(source),
                input_value={"first": "x" * 8, "second": "y" * 9},
            ),
            RendererLimits(output_bytes=16),
        )
    assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED
    frames = [json.loads(line) for line in capsysbinary.readouterr().out.splitlines()]
    assert frames == [
        {"event": "start"},
        {"event": "chunk", "data": "xxxxxxxx"},
    ]


@pytest.mark.parametrize(
    "renderer_request",
    [
        RendererRequest("parse_yaml"),
        RendererRequest("compile", source=cast(Any, 1)),
        RendererRequest("render", source="x", input_value={}),
        RendererRequest("unknown", source="x"),
    ],
)
def test_worker_handle_rejects_wrong_shapes(renderer_request: RendererRequest) -> None:
    with pytest.raises(RendererError) as error:
        _handle(renderer_request, RendererLimits())
    assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.parametrize("operation", ["parse_yaml", "compile", "render"])
def test_valid_request_supports_all_worker_operations(
    operation: str, monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: _capabilities(),
    )
    if operation == "render":
        source = "{{ value }}"
        request = RendererRequest(
            operation,
            source=source,
            digest=template_digest(source),
            input_value={"value": "ok"},
        )
    elif operation == "compile":
        request = RendererRequest(operation, source="{{ value }}")
    else:
        request = RendererRequest(operation, source="value: ok\n")
    result = _serve_once(_request_stream(request))
    assert result == 0
    assert (
        json.loads(capsysbinary.readouterr().out.splitlines()[-1])["event"]
        in {
            "end",
            "result",
        }
        or operation == "parse_yaml"
    )


def test_serve_once_sanitizes_config_and_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: _capabilities(),
    )
    assert _serve_once(io.BytesIO(b"not-json\n")) == FAILURE_EXIT
    invalid = _request_stream(RendererRequest("unknown", source="value"))
    assert _serve_once(invalid) == FAILURE_EXIT

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: (_ for _ in ()).throw(RuntimeError("secret stack")),
    )
    valid = _request_stream(RendererRequest("parse_yaml", source="value: ok\n"))
    assert _serve_once(valid) == FAILURE_EXIT
    output = capsysbinary.readouterr().out.decode()
    assert "secret stack" not in output
    assert "worker_crashed" in output

    assert _serve_once(io.BytesIO(b"x" * 20_000 + b"\n")) == FAILURE_EXIT


@pytest.mark.parametrize(
    "failure",
    [MemoryError(), OSError(errno.ENOMEM, "memory")],
)
def test_serve_once_maps_memory_failures_to_resource_exhausted(
    failure: BaseException,
    monkeypatch: pytest.MonkeyPatch,
    capsysbinary: Any,
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: _capabilities(),
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._handle",
        lambda request, limits: (_ for _ in ()).throw(failure),
    )
    stream = _request_stream(RendererRequest("compile", source="{{ value }}"))
    assert _serve_once(stream) == 0
    assert json.loads(capsysbinary.readouterr().out) == {
        "event": "error",
        "code": "resource_exhausted",
        "cause": "memory_exhausted",
    }


def test_linux_worker_fails_closed_when_required_controls_are_missing(
    monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.platform.system",
        lambda: "Linux",
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: SandboxCapabilities(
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
        ),
    )
    called: list[bool] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._handle",
        lambda request, limits: called.append(True),
    )
    stream = _request_stream(RendererRequest("parse_yaml", source="value: no\n"))
    assert _serve_once(stream) == 0
    assert json.loads(capsysbinary.readouterr().out)["code"] == "unavailable"
    assert not called


@pytest.mark.parametrize(
    ("installation_error", "expected"),
    [
        (OSError(errno.EPERM, "denied"), {"event": "error", "code": "unavailable"}),
        (ValueError(), {"event": "error", "code": "unavailable"}),
        (
            OSError(errno.ENOMEM, "memory"),
            {
                "event": "error",
                "code": "resource_exhausted",
            },
        ),
    ],
)
def test_sandbox_installation_exception_is_unavailable(
    installation_error: Exception,
    expected: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsysbinary: Any,
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: (_ for _ in ()).throw(installation_error),
    )
    stream = _request_stream(RendererRequest("parse_yaml", source="value: no\n"))
    assert _serve_once(stream) == 0
    assert json.loads(capsysbinary.readouterr().out) == expected


def test_self_test_memory_error_emits_specific_cause(
    monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: _capabilities(),
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._consume_memory_until_limited",
        lambda: (_ for _ in ()).throw(MemoryError()),
    )
    assert _self_test("memory") == RESOURCE_EXIT
    assert json.loads(capsysbinary.readouterr().out) == {
        "event": "error",
        "code": "resource_exhausted",
        "cause": "memory_exhausted",
    }


def test_cpu_signal_emits_resource_error_and_exits(
    monkeypatch: pytest.MonkeyPatch, capsysbinary: Any
) -> None:
    exits: list[int] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.os._exit",
        exits.append,
    )
    _cpu_limit_exceeded(signal.SIGXCPU, None)
    assert exits == [124]
    assert json.loads(capsysbinary.readouterr().out)["code"] == "resource_exhausted"


def test_cpu_limit_handler_is_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    installed: list[tuple[object, object]] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.signal.signal",
        lambda signum, handler: installed.append((signum, handler)),
    )
    _install_cpu_limit_handler()
    assert installed == [(signal.SIGXCPU, _cpu_limit_exceeded)]


def test_worker_main_dispatch(monkeypatch: pytest.MonkeyPatch, capsysbinary: Any) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._sandbox_report",
        lambda: SANDBOX_REPORT_EXIT,
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._self_test",
        lambda name: SELF_TEST_EXIT,
    )
    assert main(["--sandbox-report"]) == SANDBOX_REPORT_EXIT
    assert main(["--self-test", "unknown"]) == SELF_TEST_EXIT

    stream = _request_stream(RendererRequest("parse_yaml", source="ok: true\n"))
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: _capabilities(),
    )
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=stream), raising=False)
    assert main([]) == 0
    assert json.loads(capsysbinary.readouterr().out) == {
        "event": "result",
        "value": {"ok": True},
    }


def test_worker_limit_and_block_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resource, "getrlimit", lambda kind: (resource.RLIM_INFINITY, 4))
    assert _get_limit(resource.RLIMIT_CPU) == -1
    monkeypatch.setattr(resource, "getrlimit", lambda kind: (3, 4))
    assert _get_limit(resource.RLIMIT_CPU) == FINITE_LIMIT

    def denied() -> None:
        raise OSError(1, "denied")

    def other_error() -> None:
        raise OSError(5, "io")

    assert _blocked(denied)
    assert not _blocked(other_error)
    waited: list[tuple[int, int]] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.os.waitpid",
        lambda pid, options: waited.append((pid, options)) or (pid, 0),
    )
    assert not _blocked(lambda: 123)
    assert waited == [(123, 0)]
    assert not _blocked(lambda: -1)
    assert not _blocked(lambda: None)


def test_sandbox_probe_child_exits_without_falling_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class ChildExit(BaseException):
        def __init__(self, status: int) -> None:
            self.status = status

    def exit_child(status: int) -> None:
        raise ChildExit(status)

    waited: list[tuple[int, int]] = []
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.os._exit",
        exit_child,
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.os.waitpid",
        lambda pid, options: waited.append((pid, options)) or (pid, 0),
    )

    with pytest.raises(ChildExit) as child_exit:
        _blocked(lambda: 0)
    assert child_exit.value.status == 0
    assert waited == []

    assert not _blocked(lambda: 123)
    assert waited == [(123, 0)]
    assert not _blocked(lambda: None)


def test_sandbox_report_uses_runtime_results(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker.initialize_worker_sandbox",
        lambda limits, **kwargs: _capabilities(),
    )
    results = iter([True, True, True])
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._blocked", lambda call: next(results)
    )
    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.worker._get_limit",
        lambda kind: {resource.RLIMIT_CPU: 1, resource.RLIMIT_NOFILE: 16}.get(kind, 128),
    )
    assert _sandbox_report() == 0
    output = capsys.readouterr().out
    assert len(output.splitlines()) == 1
    report = json.loads(output)
    assert report["network_blocked"]
    assert report["subprocess_blocked"]
    assert report["file_open_blocked"]
    assert report["capabilities"]["seccomp"]


def test_write_error_is_constant(capsysbinary: Any) -> None:
    _write_error(ErrorCode.UNAVAILABLE)
    assert json.loads(capsysbinary.readouterr().out) == {
        "event": "error",
        "code": "unavailable",
    }
