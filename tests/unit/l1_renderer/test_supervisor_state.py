from __future__ import annotations

import asyncio
import signal
import sys
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import (
    CompiledTemplate,
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
)
from ars.plugin_runtime.l1.renderer import ipc as ipc_module
from ars.plugin_runtime.l1.renderer import supervisor as supervisor_module
from ars.plugin_runtime.l1.renderer.exchange_outcome import exchange_result
from ars.plugin_runtime.l1.renderer.ipc import WorkerExit, exchange_worker
from ars.plugin_runtime.l1.renderer.models import template_digest
from ars.plugin_runtime.l1.renderer.queue_state import fail_queued, purge_inactive_queued
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.sentinel import SENTINEL_EXEC_FAILED
from ars.plugin_runtime.l1.renderer.supervisor import _Job

_NONZERO_WORKER_EXIT = 73


def _command(code: str) -> tuple[str, ...]:
    return (sys.executable, "-c", code)


def _job(
    *,
    deadline: float,
    queue_deadline: float,
    frame: bytes = b"{}\n",
) -> _Job:
    return _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=asyncio.get_running_loop().create_future(),
        queue_deadline=queue_deadline,
        execution_deadline=deadline,
    )


@pytest.mark.asyncio
async def test_public_operations_reject_wrong_worker_results() -> None:
    compile_worker = (
        "import sys; sys.stdin.buffer.readline(); "
        'sys.stdout.write(\'{"event":"result","value":[]}\\n\'); sys.stdout.flush()'
    )
    async with L1Renderer(_worker_command=_command(compile_worker)) as renderer:
        with pytest.raises(RendererError) as compile_error:
            await renderer.compile("{{ value }}")
    assert compile_error.value.code is ErrorCode.WORKER_CRASHED

    source = "{{ value }}"
    compiled = CompiledTemplate(source=source, digest=template_digest(source), ast_nodes=2)
    render_worker = (
        "import sys; sys.stdin.buffer.readline(); "
        'sys.stdout.write(\'{"event":"result","value":1}\\n\'); sys.stdout.flush()'
    )
    async with L1Renderer(_worker_command=_command(render_worker)) as renderer:
        with pytest.raises(RendererError) as render_error:
            await renderer.render(compiled, {"value": "x"})
    assert render_error.value.code is ErrorCode.WORKER_CRASHED


@pytest.mark.asyncio
async def test_corrupt_worker_surrogates_map_to_worker_crashed() -> None:
    result_payload = b'{"event":"result","value":"\\ud800"}\n'
    result_worker = (
        "import sys; sys.stdin.buffer.readline(); "
        f"sys.stdout.buffer.write({result_payload!r}); sys.stdout.buffer.flush()"
    )
    async with L1Renderer(_worker_command=_command(result_worker)) as renderer:
        with pytest.raises(RendererError) as result_error:
            await renderer.parse_yaml("value: corrupt\n")

    chunk_payload = b'{"event":"start"}\n{"event":"chunk","data":"\\ud800"}\n{"event":"end"}\n'
    chunk_worker = (
        "import sys; sys.stdin.buffer.readline(); "
        f"sys.stdout.buffer.write({chunk_payload!r}); sys.stdout.buffer.flush()"
    )
    source = "{{ value }}"
    compiled = CompiledTemplate(source=source, digest=template_digest(source), ast_nodes=2)
    async with L1Renderer(_worker_command=_command(chunk_worker)) as renderer:
        with pytest.raises(RendererError) as chunk_error:
            await renderer.render(compiled, {"value": "x"})

    assert result_error.value.code is ErrorCode.WORKER_CRASHED
    assert chunk_error.value.code is ErrorCode.WORKER_CRASHED


@pytest.mark.asyncio
async def test_render_preflight_rejects_type_digest_and_size() -> None:
    renderer = L1Renderer(RendererLimits(template_bytes=8))
    with pytest.raises(RendererError) as wrong_type:
        await renderer.render(cast(Any, "not-compiled"), {})
    source = "123456789"
    oversized = CompiledTemplate(source=source, digest=template_digest(source), ast_nodes=1)
    with pytest.raises(RendererError) as too_large:
        await renderer.render(oversized, {})
    await renderer.close()
    assert wrong_type.value.code is ErrorCode.INVALID_CONFIG
    assert too_large.value.code is ErrorCode.RESOURCE_EXHAUSTED

    valid_limits = RendererLimits()
    invalid_digest = CompiledTemplate(source="x", digest="sha256:" + "0" * 64, ast_nodes=1)
    with pytest.raises(RendererError) as digest:
        await L1Renderer(valid_limits).render(invalid_digest, {})
    assert digest.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_queue_timer_is_idempotent_and_rejection_ignores_finished_future() -> None:
    renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    job = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    renderer._expire_queued(job)
    with pytest.raises(RendererError) as expired:
        await job.future
    assert expired.value.code is ErrorCode.UNAVAILABLE

    second = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    second.queued = False
    renderer._expire_queued(second)
    assert not second.future.done()
    second.future.set_result(None)
    second.queued = True
    renderer._expire_queued(second)
    renderer._reject(second, ErrorCode.TIMEOUT)
    assert second.future.result() is None
    await renderer.close()


@pytest.mark.asyncio
async def test_consumer_skips_aborted_and_queue_deadline_jobs() -> None:
    renderer = L1Renderer()
    await renderer.close()
    renderer._closed = False
    consumer = asyncio.create_task(renderer._consume())
    await asyncio.sleep(0)

    loop = asyncio.get_running_loop()
    aborted = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    aborted.abort.set()
    renderer._queue.put_nowait(aborted)
    await asyncio.sleep(0)
    assert not aborted.queued
    aborted.future.set_result(None)

    queue_deadline = _job(deadline=loop.time() + 10, queue_deadline=loop.time() - 1)
    renderer._queue.put_nowait(queue_deadline)
    with pytest.raises(RendererError) as unavailable:
        await queue_deadline.future

    renderer._closed = True
    renderer._queue.put_nowait(_job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10))
    await consumer
    assert unavailable.value.code is ErrorCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_queue_rewrite_preserves_unfinished_task_count() -> None:
    renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    discarded = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    discarded_without_timer = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    retained = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    discarded.queue_timer = loop.call_later(10, lambda: None)
    retained.queue_timer = loop.call_later(10, lambda: None)
    renderer._queue.put_nowait(discarded)
    renderer._queue.put_nowait(discarded_without_timer)
    renderer._queue.put_nowait(retained)
    discarded.abort.set()
    discarded_without_timer.abort.set()

    purge_inactive_queued(renderer._queue)
    joined = asyncio.create_task(renderer._queue.join())
    await asyncio.sleep(0)
    assert renderer._queue.qsize() == 1
    assert not joined.done()
    assert discarded.queue_timer.cancelled()

    queued = renderer._queue.get_nowait()
    assert queued is retained
    renderer._queue.task_done()
    await asyncio.wait_for(joined, timeout=0.5)
    retained.queue_timer.cancel()
    await renderer.close()


@pytest.mark.asyncio
async def test_consumer_failure_and_preexisting_result_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    failed = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)

    async def unexpected(job: _Job) -> object:
        raise RuntimeError("private")

    monkeypatch.setattr(renderer, "_execute", unexpected)
    renderer._ensure_consumer()
    renderer._queue.put_nowait(failed)
    with pytest.raises(RendererError) as error:
        await failed.future
    assert error.value.code is ErrorCode.WORKER_CRASHED
    await renderer.close()

    monkeypatch.undo()
    closed_renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    finished = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)

    async def finish_job(job: _Job) -> object:
        closed_renderer._closed = True
        job.future.set_result("already-set")
        return "ignored"

    monkeypatch.setattr(closed_renderer, "_execute", finish_job)
    closed_renderer._ensure_consumer()
    closed_renderer._queue.put_nowait(finished)
    assert await finished.future == "already-set"
    await closed_renderer.close()

    monkeypatch.undo()
    unavailable_renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    unavailable = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)

    async def close_then_fail(job: _Job) -> object:
        unavailable_renderer._closed = True
        raise RuntimeError("private")

    monkeypatch.setattr(unavailable_renderer, "_execute", close_then_fail)
    unavailable_renderer._ensure_consumer()
    unavailable_renderer._queue.put_nowait(unavailable)
    with pytest.raises(RendererError) as closed:
        await unavailable.future
    assert closed.value.code is ErrorCode.UNAVAILABLE
    await unavailable_renderer.close()


@pytest.mark.asyncio
async def test_fail_queued_without_timer_and_finish_without_consumer() -> None:
    renderer = L1Renderer()
    job = _job(
        deadline=asyncio.get_running_loop().time() + 10,
        queue_deadline=asyncio.get_running_loop().time() + 10,
    )
    renderer._queue.put_nowait(job)
    fail_queued(renderer._queue)
    with pytest.raises(RendererError):
        await job.future
    await renderer._wait_for_shutdown(renderer._ensure_shutdown_task())
    await renderer.close()


@pytest.mark.asyncio
async def test_fail_queued_cancels_each_queue_timer() -> None:
    renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    job = _job(deadline=loop.time() + 10, queue_deadline=loop.time() + 10)
    job.queue_timer = loop.call_later(10, lambda: None)
    renderer._queue.put_nowait(job)

    fail_queued(renderer._queue)

    assert job.queue_timer.cancelled()
    with pytest.raises(RendererError) as error:
        await job.future
    assert error.value.code is ErrorCode.UNAVAILABLE
    await renderer.close()


@pytest.mark.asyncio
async def test_spawn_value_error_and_exchange_result_signal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer(_worker_command=("bad\x00path",))
    async with renderer:
        with pytest.raises(RendererError) as spawn:
            await renderer.parse_yaml("value: ok\n")
    assert spawn.value.code is ErrorCode.UNAVAILABLE

    async def raise_cpu_exit() -> object:
        raise WorkerExit(-signal.SIGXCPU)

    cpu_exit = asyncio.create_task(raise_cpu_exit())
    await asyncio.sleep(0)
    with pytest.raises(RendererError) as cpu:
        await exchange_result(cpu_exit)
    assert cpu.value.code is ErrorCode.RESOURCE_EXHAUSTED

    async def raise_exec_failed() -> object:
        raise WorkerExit(SENTINEL_EXEC_FAILED)

    exec_failed = asyncio.create_task(raise_exec_failed())
    await asyncio.sleep(0)
    with pytest.raises(RendererError) as unavailable:
        await exchange_result(exec_failed)
    assert unavailable.value.code is ErrorCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_exchange_preserves_nonzero_exit_when_write_breaks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    release = asyncio.Event()

    async def broken_write(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise BrokenPipeError

    async def pending_read(*args: object, **kwargs: object) -> object:
        del args, kwargs
        await release.wait()
        return None

    async def drained(stream: object) -> None:
        del stream

    async def nonzero_status(fd: int) -> int:
        del fd
        return _NONZERO_WORKER_EXIT

    monkeypatch.setattr(ipc_module, "write_request", broken_write)
    monkeypatch.setattr(ipc_module, "read_response", pending_read)
    monkeypatch.setattr(ipc_module, "drain_stderr", drained)
    monkeypatch.setattr(ipc_module, "read_worker_exit", nonzero_status)
    process = SimpleNamespace(stdin=object(), stdout=object(), stderr=object())
    try:
        with pytest.raises(WorkerExit) as error:
            await exchange_worker(
                cast(Any, process),
                RendererRequest("parse_yaml", source="value: ok\n"),
                renderer.limits,
                status_fd=1,
            )
        assert error.value.returncode == _NONZERO_WORKER_EXIT
    finally:
        release.set()
        await renderer.close()


@pytest.mark.asyncio
async def test_exchange_requires_pipes() -> None:
    renderer = L1Renderer()
    fake = SimpleNamespace(stdin=None, stdout=None, stderr=None)
    with pytest.raises(RendererError) as error:
        await exchange_worker(
            cast(Any, fake),
            RendererRequest("parse_yaml", source="value: ok\n"),
            renderer.limits,
        )
    await renderer.close()
    assert error.value.code is ErrorCode.WORKER_CRASHED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "expected_error"),
    [
        (
            'sys.stdout.write(\'{"event":"result","value":1}\\n\'); sys.stdout.flush()',
            False,
        ),
        (
            'sys.stdout.write(\'{"event":"error","code":"invalid_config"}\\n\'); '
            "sys.stdout.flush()",
            True,
        ),
    ],
)
async def test_execute_converts_inflight_results_to_unavailable_after_close(
    response: str, expected_error: bool
) -> None:
    code = "import sys,time; sys.stdin.buffer.readline(); time.sleep(0.1); " + response
    renderer = L1Renderer(_worker_command=_command(code))
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 1,
    )
    execution = asyncio.create_task(renderer._execute(job))
    for _ in range(100):
        if renderer._active_process is not None:
            break
        await asyncio.sleep(0.01)
    renderer._closed = True
    if expected_error:
        with pytest.raises(RendererError) as error:
            await execution
        assert error.value.code is ErrorCode.UNAVAILABLE
    else:
        with pytest.raises(RendererError) as error:
            await execution
        assert error.value.code is ErrorCode.UNAVAILABLE
    await renderer.close()


@pytest.mark.asyncio
async def test_exchange_waits_for_process_before_reading_completed_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stdin:
        def write(self, value: bytes) -> None:
            del value

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    class Process:
        pid = 1
        returncode: int | None = None
        stdin = Stdin()
        stdout = object()
        stderr = object()

        async def wait(self) -> int:
            self.returncode = 0
            return 0

    async def delayed_response(stream: object, *, ipc_limit: int, output_limit: int) -> object:
        del stream, ipc_limit, output_limit
        await asyncio.sleep(0.01)
        return {"done": True}

    async def drained(stream: object) -> None:
        del stream

    monkeypatch.setattr(ipc_module, "read_response", delayed_response)
    monkeypatch.setattr(ipc_module, "drain_stderr", drained)
    result = await exchange_worker(
        cast(Any, Process()),
        RendererRequest("parse_yaml", source="value: ok\n"),
        RendererLimits(),
    )
    assert result == {"done": True}


@pytest.mark.asyncio
async def test_execute_rejects_missing_execution_deadline() -> None:
    code = "import time; time.sleep(30)"
    renderer = L1Renderer(_worker_command=_command(code))
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
    )
    with pytest.raises(RendererError) as error:
        await renderer._execute(job)
    await renderer.close()
    assert error.value.code is ErrorCode.WORKER_CRASHED


@pytest.mark.asyncio
async def test_execute_maps_startup_timeout_to_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 1,
    )

    async def verified(deadline: float | None = None) -> None:
        del deadline

    async def slow_start(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise TimeoutError("startup report timeout")

    monkeypatch.setattr(renderer, "_verify_available", verified)
    monkeypatch.setattr(supervisor_module, "spawn_owned_worker", slow_start)
    with pytest.raises(RendererError) as error:
        await renderer._execute(job)
    await renderer.close()

    assert error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_exchange_propagates_writer_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class BadStdin:
        def write(self, data: bytes, /) -> None:
            del data
            raise BrokenPipeError

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    class Process:
        pid = 1
        returncode = 0
        stdin = BadStdin()
        stdout = object()
        stderr = object()

        async def wait(self) -> int:
            return 0

    async def never(stream: object, *, ipc_limit: int, output_limit: int) -> object:
        del stream, ipc_limit, output_limit
        await asyncio.Event().wait()

    async def drained(stream: object) -> None:
        del stream

    monkeypatch.setattr(ipc_module, "read_response", never)
    monkeypatch.setattr(ipc_module, "drain_stderr", drained)
    with pytest.raises(BrokenPipeError):
        await exchange_worker(
            cast(Any, Process()),
            RendererRequest("parse_yaml", source="value: ok\n"),
            RendererLimits(),
        )


@pytest.mark.asyncio
async def test_exchange_accepts_stdout_completion_before_writer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stream:
        def write(self, data: bytes, /) -> None:
            del data

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    class Process:
        pid = 1
        returncode = 0
        stdin = Stream()
        stdout = object()
        stderr = object()

        async def wait(self) -> int:
            return 0

    async def slow_writer(stream: object, request: object, limits: object) -> None:
        del stream, request, limits
        await asyncio.Event().wait()

    async def response(stream: object, *, ipc_limit: int, output_limit: int) -> object:
        del stream, ipc_limit, output_limit
        return "done"

    async def drained(stream: object) -> None:
        del stream

    monkeypatch.setattr(ipc_module, "write_request", slow_writer)
    monkeypatch.setattr(ipc_module, "read_response", response)
    monkeypatch.setattr(ipc_module, "drain_stderr", drained)
    result = await exchange_worker(
        cast(Any, Process()),
        RendererRequest("parse_yaml", source="value: ok\n"),
        RendererLimits(),
    )
    assert result == "done"
