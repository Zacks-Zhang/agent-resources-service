from __future__ import annotations

import encodings.unicode_escape  # noqa: F401 - preload before filesystem lockdown
import errno
import json
import os
import platform
import resource
import signal
import socket
import statistics
import sys
import time
from typing import Any

import jinja2.debug  # noqa: F401 - preload exception rendering before lockdown

from .errors import ErrorCode, RendererError
from .limits import RendererLimits
from .protocol import (
    encode_frame,
)
from .request import RendererRequest, read_request
from .sandbox import initialize_worker_sandbox
from .templating import compile_template, render_template
from .yaml_codec import parse_yaml_document

_SELF_TEST_ARGUMENT_COUNT = 2


def _write(frame: dict[str, object]) -> None:
    sys.stdout.buffer.write(encode_frame(frame))
    sys.stdout.buffer.flush()


def _write_error(code: ErrorCode, *, cause: str | None = None) -> None:
    frame: dict[str, object] = {"event": "error", "code": code.value}
    if cause is not None:
        frame["cause"] = cause
    _write(frame)


def _handle(
    request: RendererRequest,
    limits: RendererLimits,
) -> None:
    operation = request.operation
    if operation == "parse_yaml":
        if not isinstance(request.source, str):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        _write({"event": "result", "value": parse_yaml_document(request.source, limits)})
        return
    if operation == "compile":
        if not isinstance(request.source, str):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        _, digest, ast_nodes = compile_template(request.source, limits)
        _write(
            {
                "event": "result",
                "value": {"digest": digest, "ast_nodes": ast_nodes},
            }
        )
        return
    if operation != "render":
        raise RendererError(ErrorCode.INVALID_CONFIG)
    if not isinstance(request.source, str) or not isinstance(request.digest, str):
        raise RendererError(ErrorCode.INVALID_CONFIG)
    _write({"event": "start"})
    output_bytes = 0
    for chunk in render_template(
        request.source,
        request.input_value,
        request.digest,
        limits,
    ):
        output_bytes += len(chunk.encode("utf-8"))
        if output_bytes > limits.output_bytes:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        _write({"event": "chunk", "data": chunk})
    _write({"event": "end"})


def _initialize_sandbox_for_operation(limits: RendererLimits):
    try:
        capabilities = initialize_worker_sandbox(
            limits,
            require_execution_namespace=True,
        )
    except (OSError, ValueError) as error:
        code = (
            ErrorCode.RESOURCE_EXHAUSTED
            if isinstance(error, OSError) and error.errno == errno.ENOMEM
            else ErrorCode.UNAVAILABLE
        )
        raise RendererError(code) from error
    if platform.system() == "Linux" and not capabilities.production_ready:
        raise RendererError(ErrorCode.UNAVAILABLE)
    return capabilities


def _serve_once(stream: Any) -> int:
    request: RendererRequest | None = None
    exit_code = 0
    try:
        request, limits = read_request(stream)
        _initialize_sandbox_for_operation(limits)
        _handle(request, limits)
    except RendererError as error:
        _write_error(error.code)
        exit_code = 0 if request is not None else 2
    except MemoryError:
        _write_error(ErrorCode.RESOURCE_EXHAUSTED, cause="memory_exhausted")
    except OSError as error:
        if error.errno == errno.ENOMEM:
            _write_error(ErrorCode.RESOURCE_EXHAUSTED, cause="memory_exhausted")
        else:
            _write_error(ErrorCode.WORKER_CRASHED)
            exit_code = 2
    except BaseException:
        _write_error(ErrorCode.WORKER_CRASHED)
        exit_code = 2
    return exit_code


def _install_cpu_limit_handler() -> None:
    signal.signal(signal.SIGXCPU, _cpu_limit_exceeded)


def _cpu_limit_exceeded(signum: int, frame: object) -> None:
    del signum, frame
    _write_error(ErrorCode.RESOURCE_EXHAUSTED, cause="cpu")
    os._exit(124)


def _get_limit(kind: int) -> int:
    value = resource.getrlimit(kind)[0]
    return -1 if value == resource.RLIM_INFINITY else value


def _blocked(call: Any) -> bool:
    try:
        result = call()
    except OSError as error:
        return error.errno in {1, 13}
    if type(result) is int:
        if result == 0:
            os._exit(0)
        if result > 0:
            os.waitpid(result, 0)
    return False


def _sandbox_report() -> int:
    limits = RendererLimits()
    capabilities = initialize_worker_sandbox(limits)
    network_blocked = _blocked(lambda: socket.socket().close())
    process_blocked = _blocked(os.fork)
    file_blocked = _blocked(lambda: open("/etc/passwd", "rb").close())
    report = {
        "capabilities": capabilities.as_dict(),
        "cpu_limit_seconds": _get_limit(resource.RLIMIT_CPU),
        "address_space_bytes": _get_limit(resource.RLIMIT_AS)
        if hasattr(resource, "RLIMIT_AS")
        else -1,
        "open_files": _get_limit(resource.RLIMIT_NOFILE),
        "network_blocked": network_blocked,
        "subprocess_blocked": process_blocked,
        "file_open_blocked": file_blocked,
    }
    json.dump(report, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
    sys.stdout.flush()
    return 0


def _self_test(resource_name: str) -> int:
    try:
        initialize_worker_sandbox(RendererLimits())
        if resource_name == "hang":
            _sleep_until_limited()
        elif resource_name == "cpu":
            _consume_cpu_until_limited()
        elif resource_name == "memory":
            _consume_memory_until_limited()
        elif resource_name == "crash":
            _crash_self()
        else:
            return 2
        return 0
    except MemoryError:
        _write_error(ErrorCode.RESOURCE_EXHAUSTED, cause="memory_exhausted")
        return 124


def _sleep_until_limited() -> None:
    time.sleep(30)


def _consume_cpu_until_limited() -> None:
    value = 0
    while _cpu_probe_iteration():
        value = (value + 1) % 2**63


def _consume_memory_until_limited() -> None:
    blocks: list[bytearray] = []
    while _memory_probe_iteration():
        block = bytearray(1024 * 1024)
        statistics.mean([len(block)] * 1024)
        blocks.append(block)


def _cpu_probe_iteration() -> bool:
    return True


def _memory_probe_iteration() -> bool:
    return True


def _crash_self() -> None:
    os.kill(os.getpid(), signal.SIGKILL)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--sandbox-report"]:
        return _sandbox_report()
    if len(arguments) == _SELF_TEST_ARGUMENT_COUNT and arguments[0] == "--self-test":
        _install_cpu_limit_handler()
        return _self_test(arguments[1])
    _install_cpu_limit_handler()
    return _serve_once(sys.stdin.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
