from __future__ import annotations

import asyncio
import contextlib
import os
import platform
import sys
from dataclasses import dataclass, field

from . import request as renderer_request
from .availability import resolve_renderer_capability, verify_renderer_available
from .errors import ErrorCode, RendererError
from .exchange_outcome import await_exchange_outcome, exchange_result
from .execution import cleanup_execution
from .ipc import ProtocolFailure, WorkerExit, drain_stderr, read_response
from .json_stream import validate_json_bytes
from .limits import RendererLimits
from .models import CompiledTemplate, template_digest
from .process import (
    read_worker_exit as process_read_worker_exit,
)
from .process import spawn_owned_worker
from .process_group import ProcessGroupSentinel
from .queue_state import (
    abort_if_cancelled,
    discard_queued,
    fail_queued,
    purge_inactive_queued,
)
from .reaper import (
    PID1_IDENTITY_FD_ENV,
    Pid1ReaperCapability,
    detect_pid1_reaper,
    verify_pid1_reaper_identity,
)
from .request import write_request


@dataclass(slots=True)
class _Job:
    request: renderer_request.RendererRequest
    future: asyncio.Future[object]
    queue_deadline: float
    execution_deadline: float | None = None
    abort: asyncio.Event = field(default_factory=asyncio.Event)
    queued: bool = True
    queue_timer: asyncio.TimerHandle | None = None


class L1Renderer:
    """A bounded supervisor for disposable YAML and Jinja worker processes."""

    def __init__(
        self,
        limits: RendererLimits | None = None,
        *,
        _worker_command: tuple[str, ...] | None = None,
    ) -> None:
        self.limits = limits or RendererLimits()
        self._queue: asyncio.Queue[_Job] = asyncio.Queue(maxsize=self.limits.queue_capacity)
        self._consumer_task: asyncio.Task[None] | None = None
        self._active_job: _Job | None = None
        self._active_process: asyncio.subprocess.Process | None = None
        self._closed = False
        self._close_lock = asyncio.Lock()
        self._pid1_reaper: Pid1ReaperCapability | None = None
        self._worker_command = _worker_command or (
            sys.executable,
            "-I",
            "-m",
            "ars.plugin_runtime.l1.renderer.worker",
        )

    async def __aenter__(self) -> L1Renderer:
        deadline = asyncio.get_running_loop().time() + self.limits.wall_time_seconds
        await self._verify_available(deadline)
        if asyncio.get_running_loop().time() >= deadline:
            raise RendererError(ErrorCode.TIMEOUT)
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        del exc_type, exc, traceback
        await self.close()

    async def parse_yaml(self, source: str | bytes) -> object:
        self._require_cached_available()
        value = renderer_request.normalize_yaml_source(source, self.limits)
        return await self._submit(renderer_request.RendererRequest("parse_yaml", source=value))

    async def compile(self, template: str) -> CompiledTemplate:
        self._require_cached_available()
        renderer_request.validate_template_source(template, self.limits)
        value = await self._submit(renderer_request.RendererRequest("compile", source=template))
        if (
            not isinstance(value, dict)
            or set(value) != {"digest", "ast_nodes"}
            or not isinstance(value["digest"], str)
            or not isinstance(value["ast_nodes"], int)
            or value["ast_nodes"] < 0
            or value["digest"] != template_digest(template)
        ):
            raise RendererError(ErrorCode.WORKER_CRASHED)
        return CompiledTemplate(
            source=template,
            digest=value["digest"],
            ast_nodes=value["ast_nodes"],
        )

    async def render(self, compiled: CompiledTemplate, input_value: object) -> str:
        self._require_cached_available()
        if not isinstance(compiled, CompiledTemplate):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        source = compiled._source
        renderer_request.validate_template_source(source, self.limits)
        validate_json_bytes(
            input_value,
            limit=self.limits.input_bytes,
            depth=self.limits.input_depth,
        )
        if template_digest(source) != compiled.digest:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        value = await self._submit(
            renderer_request.RendererRequest(
                "render",
                source=source,
                digest=compiled.digest,
                input_value=input_value,
            )
        )
        if not isinstance(value, str):
            raise RendererError(ErrorCode.WORKER_CRASHED)
        return value

    async def close(self) -> None:
        async with self._close_lock:
            if self._closed:
                await self._finish_consumer()
                return
            self._closed = True
            fail_queued(self._queue)
            active_job = self._active_job
            if active_job is not None:
                active_job.abort.set()
                self._reject(active_job, ErrorCode.UNAVAILABLE)
            if self._consumer_task is not None and self._active_job is None:
                self._consumer_task.cancel()
            await self._finish_consumer()

    def _require_open(self) -> None:
        if self._closed:
            raise RendererError(ErrorCode.UNAVAILABLE)

    def _require_cached_available(self) -> None:
        self._require_open()
        if (
            platform.system() == "Linux"
            and self._pid1_reaper is not None
            and not self._pid1_reaper.ready
        ):
            raise RendererError(ErrorCode.UNAVAILABLE)

    async def _verify_available(self, deadline: float | None = None) -> None:
        self._require_cached_available()
        if platform.system() == "Linux" and self._pid1_reaper is None:
            self._pid1_reaper = await resolve_renderer_capability(
                deadline,
                detector=detect_pid1_reaper,
            )
            self._require_cached_available()
        if self._pid1_reaper is None:
            return
        await verify_renderer_available(
            self._pid1_reaper,
            deadline,
            detector=detect_pid1_reaper,
            verifier=verify_pid1_reaper_identity,
        )

    async def _submit(self, request: renderer_request.RendererRequest) -> object:
        self._require_cached_available()
        purge_inactive_queued(self._queue)
        if self._queue.full():
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        now = asyncio.get_running_loop().time()
        job = _Job(
            request=request,
            future=asyncio.get_running_loop().create_future(),
            queue_deadline=now + self.limits.queue_wait_seconds,
        )
        job.future.add_done_callback(lambda future: abort_if_cancelled(self._queue, job, future))
        job.queue_timer = asyncio.get_running_loop().call_later(
            self.limits.queue_wait_seconds,
            self._expire_queued,
            job,
        )
        self._queue.put_nowait(job)
        self._ensure_consumer()
        try:
            return await job.future
        except asyncio.CancelledError:
            job.abort.set()
            job.future.cancel()
            discard_queued(self._queue, job)
            raise

    def _ensure_consumer(self) -> None:
        if self._consumer_task is None or self._consumer_task.done():
            self._consumer_task = asyncio.create_task(self._consume())

    def _expire_queued(self, job: _Job) -> None:
        if not job.queued or job.future.done():
            return
        job.abort.set()
        discard_queued(self._queue, job)
        self._reject(job, ErrorCode.UNAVAILABLE)

    async def _consume(self) -> None:
        while not self._closed:
            job = await self._queue.get()
            await self._process_job(job)
        fail_queued(self._queue)

    async def _process_job(self, job: _Job) -> None:
        job.queued = False
        if job.queue_timer is not None:
            job.queue_timer.cancel()
        try:
            await self._run_admitted_job(job)
        finally:
            self._queue.task_done()

    async def _run_admitted_job(self, job: _Job) -> None:
        if job.abort.is_set() or job.future.done():
            return
        if self._closed:
            self._reject(job, ErrorCode.UNAVAILABLE)
            return
        now = asyncio.get_running_loop().time()
        if now >= job.queue_deadline:
            self._reject(job, ErrorCode.UNAVAILABLE)
            return
        job.execution_deadline = now + self.limits.wall_time_seconds
        self._active_job = job
        try:
            result = await self._execute(job)
        except RendererError as error:
            self._reject(job, error.code)
        except Exception:
            code = ErrorCode.UNAVAILABLE if self._closed else ErrorCode.WORKER_CRASHED
            self._reject(job, code)
        else:
            if not job.future.done():
                job.future.set_result(result)
        finally:
            self._active_job = None

    @staticmethod
    def _reject(job: _Job, code: ErrorCode) -> None:
        if not job.future.done():
            job.future.set_exception(RendererError(code))

    async def _finish_consumer(self) -> None:
        task = self._consumer_task
        if task is None:
            return
        await asyncio.gather(task, return_exceptions=True)
        self._consumer_task = None
        self._active_process = None

    async def _execute(self, job: _Job) -> object:
        deadline = job.execution_deadline
        if deadline is None:
            raise RendererError(ErrorCode.WORKER_CRASHED)
        if asyncio.get_running_loop().time() >= deadline:
            raise RendererError(ErrorCode.TIMEOUT)
        await self._verify_available(deadline)
        if asyncio.get_running_loop().time() >= deadline:
            raise RendererError(ErrorCode.TIMEOUT)
        if job.abort.is_set() or job.future.done():
            raise RendererError(ErrorCode.UNAVAILABLE)
        self._require_open()
        identity_fd = self._pid1_reaper.identity_fd if self._pid1_reaper is not None else None
        environment = {
            "PYTHONHASHSEED": "0",
            "PYTHONIOENCODING": "utf-8",
            "LANG": "C.UTF-8",
        }
        if identity_fd is not None:
            environment[PID1_IDENTITY_FD_ENV] = str(identity_fd)
        process: asyncio.subprocess.Process | None = None
        owner: ProcessGroupSentinel | None = None
        exchange: asyncio.Task[object] | None = None
        aborted: asyncio.Task[bool] | None = None
        status_read: int | None = None
        try:
            process, owner, status_read = await spawn_owned_worker(
                self._worker_command,
                environment,
                identity_fd,
                deadline=deadline,
            )
            self._active_process = process
            exchange = asyncio.create_task(self._exchange(process, job.request, status_read))
            aborted = asyncio.create_task(job.abort.wait())
            return await await_exchange_outcome(
                exchange,
                aborted,
                job.abort,
                deadline,
                self._is_closed,
            )
        except TimeoutError as error:
            raise RendererError(ErrorCode.TIMEOUT) from error
        except (OSError, ValueError) as error:
            raise RendererError(ErrorCode.UNAVAILABLE) from error
        finally:
            try:
                await cleanup_execution(process, owner, exchange, aborted)
            finally:
                if status_read is not None:
                    with contextlib.suppress(OSError):
                        os.close(status_read)
                if process is not None:
                    self._active_process = None

    async def _exchange_result(self, exchange: asyncio.Task[object]) -> object:
        return await exchange_result(exchange)

    def _is_closed(self) -> bool:
        return self._closed

    async def _exchange(
        self,
        process: asyncio.subprocess.Process,
        request: renderer_request.RendererRequest,
        status_fd: int | None = None,
    ) -> object:
        tasks: list[asyncio.Task[object]] = []
        try:
            if process.stdin is None or process.stdout is None or process.stderr is None:
                raise RendererError(ErrorCode.WORKER_CRASHED)
            writer = asyncio.create_task(write_request(process.stdin, request, self.limits))
            tasks.append(writer)
            stdout = asyncio.create_task(
                read_response(
                    process.stdout,
                    ipc_limit=self.limits.ipc_bytes,
                    output_limit=self.limits.output_bytes,
                )
            )
            tasks.append(stdout)
            stderr = asyncio.create_task(drain_stderr(process.stderr))
            tasks.append(stderr)
            if status_fd is None:
                worker_exit = asyncio.create_task(self._wait_process_status(process))
            else:
                worker_exit = asyncio.create_task(process_read_worker_exit(status_fd))
            tasks.append(worker_exit)
            try:
                done, _ = await asyncio.wait(
                    {writer, stdout},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if writer in done and writer.exception() is not None:
                    await writer
                if stdout in done:
                    result = await stdout
                else:
                    await writer
                    result = await stdout
            except (ProtocolFailure, BrokenPipeError):
                returncode = await worker_exit
                if returncode != 0:
                    raise WorkerExit(returncode) from None
                raise
            returncode = await worker_exit
            if returncode != 0:
                raise WorkerExit(returncode)
            await stderr
            return result
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    @staticmethod
    async def _wait_process_status(process: asyncio.subprocess.Process) -> int:
        await process.wait()
        return 0 if process.returncode is None else process.returncode
