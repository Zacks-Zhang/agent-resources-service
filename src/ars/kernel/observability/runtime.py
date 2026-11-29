from __future__ import annotations

import asyncio
import math
import queue
import threading
import time
from typing import Protocol

from ars.kernel.quota.models import (
    BackpressureError,
    QuotaConflictError,
    QuotaExceededError,
    QuotaUnavailableError,
)

from .models import (
    LogEvent,
    LogLevel,
    LogRecord,
    MetricLabels,
    MetricName,
    MetricSample,
    ObservabilityStats,
    RuntimeResult,
    SafeError,
    SafeErrorCode,
)

Observation = MetricSample | LogRecord
_MAX_BUFFER = 100_000
_POLL_SECONDS = 0.05


class MetricSink(Protocol):
    def write(self, sample: MetricSample) -> None: ...


class LogSink(Protocol):
    def write(self, record: LogRecord) -> None: ...


_ERROR_CLASSES: tuple[tuple[type[BaseException], SafeErrorCode, bool, RuntimeResult], ...] = (
    (asyncio.CancelledError, SafeErrorCode.REQUEST_CANCELLED, False, RuntimeResult.CANCELLED),
    (BackpressureError, SafeErrorCode.CAPACITY_REJECTED, True, RuntimeResult.REJECTED),
    (QuotaExceededError, SafeErrorCode.RATE_LIMITED, True, RuntimeResult.REJECTED),
    (QuotaConflictError, SafeErrorCode.CONFLICT, False, RuntimeResult.REJECTED),
    (
        QuotaUnavailableError,
        SafeErrorCode.DEPENDENCY_UNAVAILABLE,
        True,
        RuntimeResult.OUTCOME_UNKNOWN,
    ),
    (TimeoutError, SafeErrorCode.REQUEST_TIMEOUT, True, RuntimeResult.FAILED),
    (PermissionError, SafeErrorCode.ACCESS_DENIED, False, RuntimeResult.REJECTED),
    (ValueError, SafeErrorCode.INVALID_INPUT, False, RuntimeResult.REJECTED),
    (ConnectionError, SafeErrorCode.DEPENDENCY_UNAVAILABLE, True, RuntimeResult.OUTCOME_UNKNOWN),
)


class SafeObservability:
    """Bounded, non-blocking observation queues with one dispatcher per sink."""

    def __init__(
        self,
        metrics: MetricSink,
        logs: LogSink,
        *,
        max_buffer: int = 256,
        shutdown_timeout_seconds: float = 1.0,
    ) -> None:
        if (
            isinstance(max_buffer, bool)
            or not isinstance(max_buffer, int)
            or not 1 <= max_buffer <= _MAX_BUFFER
        ):
            raise ValueError("max_buffer must be between 1 and 100000")
        self._shutdown_timeout = self._timeout("shutdown_timeout_seconds", shutdown_timeout_seconds)
        self._metrics = metrics
        self._logs = logs
        self._metric_queue: queue.Queue[MetricSample] = queue.Queue(maxsize=max_buffer)
        self._log_queue: queue.Queue[LogRecord] = queue.Queue(maxsize=max_buffer)
        self._condition = threading.Condition()
        self._stop = threading.Event()
        self._accepting = True
        self._pending_metrics = 0
        self._pending_logs = 0
        self._in_flight_metrics = 0
        self._in_flight_logs = 0
        self._dropped_metric_full = 0
        self._dropped_log_full = 0
        self._dropped_metric_sink_error = 0
        self._dropped_log_sink_error = 0
        self._dropped_metric_shutdown = 0
        self._dropped_log_shutdown = 0
        self._metric_thread = threading.Thread(
            target=self._run_metric_worker,
            name=f"ars-observability-metric-{id(self):x}",
            daemon=True,
        )
        self._log_thread = threading.Thread(
            target=self._run_log_worker,
            name=f"ars-observability-log-{id(self):x}",
            daemon=True,
        )
        self._metric_thread.start()
        self._log_thread.start()

    @property
    def dropped_count(self) -> int:
        return self.snapshot().dropped_count

    @property
    def buffer_size(self) -> int:
        return self._metric_queue.qsize() + self._log_queue.qsize()

    def snapshot(self) -> ObservabilityStats:
        with self._condition:
            return ObservabilityStats(
                metric_queue_depth=self._metric_queue.qsize(),
                log_queue_depth=self._log_queue.qsize(),
                metric_in_flight=self._in_flight_metrics,
                log_in_flight=self._in_flight_logs,
                dropped_metric_full=self._dropped_metric_full,
                dropped_log_full=self._dropped_log_full,
                dropped_metric_sink_error=self._dropped_metric_sink_error,
                dropped_log_sink_error=self._dropped_log_sink_error,
                dropped_metric_shutdown=self._dropped_metric_shutdown,
                dropped_log_shutdown=self._dropped_log_shutdown,
            )

    def record_metric(self, sample: MetricSample) -> bool:
        if (
            type(sample) is not MetricSample
            or type(sample.labels) is not MetricLabels
            or type(sample.name) is not MetricName
        ):
            raise TypeError("metric observations must be MetricSample")
        with self._condition:
            if not self._accepting:
                self._dropped_metric_shutdown += 1
                return False
            try:
                self._metric_queue.put_nowait(sample)
            except queue.Full:
                self._dropped_metric_full += 1
                return False
            self._pending_metrics += 1
            return True

    def record_log(self, record: LogRecord) -> bool:
        if (
            type(record) is not LogRecord
            or type(record.labels) is not MetricLabels
            or type(record.event) is not LogEvent
            or type(record.level) is not LogLevel
            or (record.error_code is not None and type(record.error_code) is not SafeErrorCode)
        ):
            raise TypeError("log observations must be LogRecord")
        with self._condition:
            if not self._accepting:
                self._dropped_log_shutdown += 1
                return False
            try:
                self._log_queue.put_nowait(record)
            except queue.Full:
                self._dropped_log_full += 1
                return False
            self._pending_logs += 1
            return True

    def flush(self, timeout_seconds: float | None = None) -> bool:
        timeout = (
            self._shutdown_timeout
            if timeout_seconds is None
            else self._timeout("timeout_seconds", timeout_seconds)
        )
        deadline = time.monotonic() + timeout
        with self._condition:
            return self._wait_pending(deadline)

    def shutdown(self, timeout_seconds: float | None = None) -> bool:
        timeout = (
            self._shutdown_timeout
            if timeout_seconds is None
            else self._timeout("timeout_seconds", timeout_seconds)
        )
        with self._condition:
            self._accepting = False
            self._stop.set()
        deadline = time.monotonic() + timeout
        with self._condition:
            self._wait_pending(deadline)
        for worker in (self._metric_thread, self._log_thread):
            remaining = deadline - time.monotonic()
            if remaining > 0:
                worker.join(remaining)
        with self._condition:
            pending = self._pending_metrics + self._pending_logs
        return (
            pending == 0 and not self._metric_thread.is_alive() and not self._log_thread.is_alive()
        )

    def record_result(self, labels: MetricLabels, *, count: int = 1) -> bool:
        return self.record_metric(
            MetricSample(name=MetricName.OUTCOMES, value=count, labels=labels)
        )

    @staticmethod
    def safe_error(error: BaseException) -> SafeError:
        for error_type, code, retryable, result in _ERROR_CLASSES:
            if isinstance(error, error_type):
                return SafeError(code=code, retryable=retryable, result=result)
        return SafeError(
            code=SafeErrorCode.INTERNAL_ERROR,
            retryable=False,
            result=RuntimeResult.OUTCOME_UNKNOWN,
        )

    def __enter__(self) -> SafeObservability:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.shutdown()

    def _run_metric_worker(self) -> None:
        while True:
            try:
                sample = self._metric_queue.get(timeout=_POLL_SECONDS)
            except queue.Empty:
                with self._condition:
                    should_exit = self._empty_queue_should_exit(
                        self._stop.is_set(), self._pending_metrics
                    )
                if should_exit:
                    return
                continue
            with self._condition:
                self._in_flight_metrics += 1
            try:
                self._metrics.write(sample)
            except asyncio.CancelledError:
                with self._condition:
                    self._dropped_metric_sink_error += 1
            except Exception:
                with self._condition:
                    self._dropped_metric_sink_error += 1
            finally:
                with self._condition:
                    self._in_flight_metrics -= 1
                    self._pending_metrics -= 1
                    self._condition.notify_all()

    def _run_log_worker(self) -> None:
        while True:
            try:
                record = self._log_queue.get(timeout=_POLL_SECONDS)
            except queue.Empty:
                with self._condition:
                    should_exit = self._empty_queue_should_exit(
                        self._stop.is_set(), self._pending_logs
                    )
                if should_exit:
                    return
                continue
            with self._condition:
                self._in_flight_logs += 1
            try:
                self._logs.write(record)
            except asyncio.CancelledError:
                with self._condition:
                    self._dropped_log_sink_error += 1
            except Exception:
                with self._condition:
                    self._dropped_log_sink_error += 1
            finally:
                with self._condition:
                    self._in_flight_logs -= 1
                    self._pending_logs -= 1
                    self._condition.notify_all()

    def _wait_pending(self, deadline: float) -> bool:
        while self._pending_metrics or self._pending_logs:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._condition.wait(remaining)
        return True

    @staticmethod
    def _timeout(name: str, value: float) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise ValueError(f"{name} must be finite and non-negative")
        return float(value)

    @staticmethod
    def _empty_queue_should_exit(stop_requested: bool, pending: int) -> bool:
        return stop_requested and pending == 0
