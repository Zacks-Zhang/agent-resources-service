from __future__ import annotations

import asyncio
import platform
import sys

from . import request as renderer_request
from .availability import resolve_renderer_capability, verify_renderer_available
from .errors import ErrorCode, RendererError
from .exchange_outcome import await_exchange_outcome
from .execution import ExecutionCleanup, public_error_code
from .ipc import exchange_worker
from .json_stream import validate_json_bytes
from .limits import RendererLimits
from .models import CompiledTemplate, template_digest
from .namespace_scan import NamespaceScanner
from .process import SpawnCleanupError, spawn_owned_worker
from .queue_state import Job as _Job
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
        self._cleanup_state: ExecutionCleanup | None = None
        self._closed = False
        self._close_lock = asyncio.Lock()
        self._shutdown_task: asyncio.Task[None] | None = None
        self._namespace_scanner = NamespaceScanner()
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
            if not self._closed:
                self._closed = True
                fail_queued(self._queue)
                active_job = self._active_job
                if active_job is not None:
                    active_job.abort.set()
                    self._reject(active_job, ErrorCode.UNAVAILABLE)
                if self._consumer_task is not None and self._active_job is None:
                    self._consumer_task.cancel()
            shutdown = self._ensure_shutdown_task()
        await self._wait_for_shutdown(shutdown)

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
            if self._queue.empty() and self._cleanup_state is None:
                await self._namespace_scanner.close()
            if self._closed:
                break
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
        except Exception as error:
            self._reject(job, public_error_code(error, self._cleanup_state, self._closed))
            self._fail_closed_on_cleanup_error(error)
        else:
            if not job.future.done():
                job.future.set_result(result)
        finally:
            if self._cleanup_state is None:
                self._active_job = None

    @staticmethod
    def _reject(job: _Job, code: ErrorCode) -> None:
        if not job.future.done():
            job.future.set_exception(RendererError(code))

    def _fail_closed_on_cleanup_error(self, error: Exception) -> None:
        if self._cleanup_state is None:
            return
        self._closed = True
        fail_queued(self._queue)
        raise error

    def _ensure_shutdown_task(self) -> asyncio.Task[None] | None:
        consumer = self._consumer_task
        cleanup_state = self._cleanup_state
        if consumer is None and cleanup_state is None:
            return None
        shutdown = self._shutdown_task
        if shutdown is not None and not shutdown.done() and not shutdown.cancelled():
            return shutdown
        if cleanup_state is not None and (consumer is None or consumer.done()):
            shutdown = asyncio.create_task(self._retry_pending_cleanup(consumer))
        else:
            assert consumer is not None
            shutdown = asyncio.create_task(self._join_consumer(consumer))
        self._shutdown_task = shutdown
        return shutdown

    async def _join_consumer(self, consumer: asyncio.Task[None]) -> None:
        try:
            await asyncio.shield(consumer)
        except asyncio.CancelledError:
            if not consumer.cancelled():
                raise
        except Exception:
            if self._active_job is not None or self._active_process is not None:
                raise
            if self._cleanup_state is not None:
                raise
        await self._finalize_stopped_consumer(consumer)

    async def _retry_pending_cleanup(self, consumer: asyncio.Task[None] | None) -> None:
        cleanup_state = self._cleanup_state
        if cleanup_state is not None:
            await self._cleanup_execution(cleanup_state)
            self._active_job = None
        await self._finalize_stopped_consumer(consumer)

    async def _finalize_stopped_consumer(
        self,
        consumer: asyncio.Task[None] | None,
    ) -> None:
        await self._namespace_scanner.close()
        if (
            self._active_job is not None
            or self._active_process is not None
            or self._cleanup_state is not None
        ):
            raise RuntimeError("renderer shutdown finished with active execution state")
        if self._consumer_task is consumer:
            self._consumer_task = None
            self._active_process = None
            self._active_job = None
            self._shutdown_task = None

    async def _wait_for_shutdown(self, shutdown: asyncio.Task[None] | None) -> None:
        if shutdown is None:
            return
        try:
            await asyncio.shield(shutdown)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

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
        cleanup_state = ExecutionCleanup()
        self._cleanup_state = cleanup_state
        try:
            (
                cleanup_state.process,
                cleanup_state.owner,
                cleanup_state.status_read,
            ) = await spawn_owned_worker(
                self._worker_command,
                environment,
                identity_fd,
                deadline=deadline,
                namespace_scanner=self._namespace_scanner,
            )
            self._active_process = cleanup_state.process
            cleanup_state.exchange = asyncio.create_task(
                exchange_worker(
                    cleanup_state.process,
                    job.request,
                    self.limits,
                    cleanup_state.status_read,
                )
            )
            cleanup_state.aborted = asyncio.create_task(job.abort.wait())
            return await await_exchange_outcome(
                cleanup_state.exchange,
                cleanup_state.aborted,
                job.abort,
                deadline,
                lambda: self._closed,
            )
        except SpawnCleanupError as error:
            cleanup_state.process = error.process
            cleanup_state.owner = error.owner
            cleanup_state.public_error_code = ErrorCode.UNAVAILABLE
            self._active_process = error.process
            raise RendererError(ErrorCode.UNAVAILABLE) from error
        except TimeoutError as error:
            raise RendererError(ErrorCode.TIMEOUT) from error
        except (OSError, ValueError) as error:
            raise RendererError(ErrorCode.UNAVAILABLE) from error
        finally:
            await self._cleanup_execution(cleanup_state)

    async def _cleanup_execution(
        self,
        cleanup_state: ExecutionCleanup,
    ) -> None:
        await cleanup_state.run(
            self._namespace_scanner,
            close_scanner=self._queue.empty(),
        )
        if self._active_process is cleanup_state.process:
            self._active_process = None
        if self._cleanup_state is cleanup_state:
            self._cleanup_state = None
