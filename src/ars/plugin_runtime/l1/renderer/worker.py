from __future__ import annotations

import encodings.unicode_escape  # noqa: F401 - preload before filesystem lockdown
import errno
import json
import os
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
    MAX_REQUEST_BYTES,
    decode_request,
    encode_frame,
    require_json_value,
)
from .sandbox import initialize_worker_sandbox
from .templating import compile_template, render_template
from .yaml_codec import parse_yaml_document

_SELF_TEST_ARGUMENT_COUNT = 2


def _write(frame: dict[str, object]) -> None:
    sys.stdout.buffer.write(encode_frame(frame))
    sys.stdout.buffer.flush()


def _write_error(code: ErrorCode) -> None:
    _write({"event": "error", "code": code.value})


def _handle(operation: str, payload: dict[str, Any], limits: RendererLimits) -> None:
    if operation == "parse_yaml":
        if set(payload) != {"source"} or not isinstance(payload["source"], str):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        _write({"event": "result", "value": parse_yaml_document(payload["source"], limits)})
        return
    if operation == "compile":
        if set(payload) != {"source"} or not isinstance(payload["source"], str):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        _, digest, ast_nodes = compile_template(payload["source"], limits)
        _write(
            {
                "event": "result",
                "value": {"digest": digest, "ast_nodes": ast_nodes},
            }
        )
        return
    if operation != "render":
        raise RendererError(ErrorCode.INVALID_CONFIG)
    if (
        set(payload) != {"source", "digest", "input"}
        or not isinstance(payload["source"], str)
        or not isinstance(payload["digest"], str)
    ):
        raise RendererError(ErrorCode.INVALID_CONFIG)
    require_json_value(payload["input"], limit=limits.input_bytes)
    _write({"event": "start"})
    output_bytes = 0
    for chunk in render_template(payload["source"], payload["input"], payload["digest"], limits):
        output_bytes += len(chunk.encode("utf-8"))
        if output_bytes > limits.output_bytes:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        _write({"event": "chunk", "data": chunk})
    _write({"event": "end"})


def _serve_once(frame: bytes) -> int:
    operation = ""
    try:
        if len(frame) > MAX_REQUEST_BYTES or not frame.endswith(b"\n"):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        operation, limits, payload = decode_request(frame)
        initialize_worker_sandbox(limits)
        _handle(operation, payload, limits)
        return 0
    except RendererError as error:
        _write_error(error.code)
        return 0 if operation else 2
    except MemoryError:
        _write_error(ErrorCode.RESOURCE_EXHAUSTED)
        return 0
    except OSError as error:
        if error.errno == errno.ENOMEM:
            _write_error(ErrorCode.RESOURCE_EXHAUSTED)
            return 0
        _write_error(ErrorCode.WORKER_CRASHED)
        return 2
    except BaseException:
        _write_error(ErrorCode.WORKER_CRASHED)
        return 2


def _install_cpu_limit_handler() -> None:
    signal.signal(signal.SIGXCPU, _cpu_limit_exceeded)


def _cpu_limit_exceeded(signum: int, frame: object) -> None:
    del signum, frame
    _write_error(ErrorCode.RESOURCE_EXHAUSTED)
    os._exit(124)


def _get_limit(kind: int) -> int:
    value = resource.getrlimit(kind)[0]
    return -1 if value == resource.RLIM_INFINITY else value


def _blocked(call: Any) -> bool:
    try:
        result = call()
    except OSError as error:
        return error.errno in {1, 13}
    if isinstance(result, int) and result > 0:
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
    frame = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
    _install_cpu_limit_handler()
    return _serve_once(frame)


if __name__ == "__main__":
    raise SystemExit(main())
