from __future__ import annotations

import asyncio
from collections import deque
from typing import Protocol

from ars.kernel.quota.models import (
    BackpressureError,
    QuotaConflictError,
    QuotaExceededError,
    QuotaUnavailableError,
)

from .models import (
    LogRecord,
    MetricLabels,
    MetricName,
    MetricSample,
    RuntimeResult,
    SafeError,
    SafeErrorCode,
)

Observation = MetricSample | LogRecord
_MAX_BUFFER = 100_000


class MetricSink(Protocol):
    def write(self, sample: MetricSample) -> None: ...


class LogSink(Protocol):
    def write(self, record: LogRecord) -> None: ...


_ERROR_CLASSES: tuple[tuple[type[BaseException], SafeErrorCode, bool, RuntimeResult], ...] = (
    (asyncio.CancelledError, SafeErrorCode.REQUEST_CANCELLED, False, RuntimeResult.CANCELLED),
    (
        BackpressureError,
        SafeErrorCode.CAPACITY_REJECTED,
        True,
        RuntimeResult.REJECTED,
    ),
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
    """Allowlist-only observations with a bounded, non-blocking local buffer."""

    def __init__(self, metrics: MetricSink, logs: LogSink, *, max_buffer: int = 256) -> None:
        if not 1 <= max_buffer <= _MAX_BUFFER:
            raise ValueError("max_buffer must be between 1 and 100000")
        self._metrics = metrics
        self._logs = logs
        self._max_buffer = max_buffer
        self._metric_buffer: deque[MetricSample] = deque()
        self._log_buffer: deque[LogRecord] = deque()
        self._dropped = 0

    @property
    def dropped_count(self) -> int:
        return self._dropped

    @property
    def buffer_size(self) -> int:
        return len(self._metric_buffer) + len(self._log_buffer)

    def record_metric(self, sample: MetricSample) -> bool:
        if not isinstance(sample, MetricSample):
            raise TypeError("metric observations must be MetricSample")
        return self._enqueue(sample, self._metric_buffer)

    def record_log(self, record: LogRecord) -> bool:
        if not isinstance(record, LogRecord):
            raise TypeError("log observations must be LogRecord")
        return self._enqueue(record, self._log_buffer)

    def flush(self) -> None:
        self._flush_metrics()
        self._flush_logs()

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

    def _enqueue[T: Observation](self, observation: T, buffer: deque[T]) -> bool:
        if len(buffer) >= self._max_buffer:
            if isinstance(observation, MetricSample):
                self._flush_metrics()
            else:
                self._flush_logs()
        if len(buffer) >= self._max_buffer:
            self._dropped += 1
            return False
        buffer.append(observation)
        if isinstance(observation, MetricSample):
            self._flush_metrics()
        else:
            self._flush_logs()
        return not buffer

    def _flush_metrics(self) -> None:
        while self._metric_buffer:
            sample = self._metric_buffer[0]
            try:
                self._metrics.write(sample)
            except Exception:
                return
            self._metric_buffer.popleft()

    def _flush_logs(self) -> None:
        while self._log_buffer:
            record = self._log_buffer[0]
            try:
                self._logs.write(record)
            except Exception:
                return
            self._log_buffer.popleft()
