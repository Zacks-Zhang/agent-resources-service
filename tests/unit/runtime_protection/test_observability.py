from __future__ import annotations

import asyncio
import json
import threading
import time
from dataclasses import dataclass, fields
from typing import cast

import pytest

from ars.kernel.observability import (
    LogEvent,
    LogLevel,
    LogRecord,
    MetricLabels,
    MetricName,
    MetricSample,
    ObservationKind,
    ProtocolVersion,
    ProviderType,
    RuntimeDomain,
    RuntimeOperation,
    RuntimeResult,
    SafeError,
    SafeErrorCode,
    SafeObservability,
)
from ars.kernel.quota import (
    BackpressureError,
    BackpressureReason,
    QuotaConflictError,
    QuotaExceededError,
    QuotaUnavailableError,
)

SECRETS = ("Bearer raw-token", "secret-value", "cookie-value", "private document")


def labels(result: RuntimeResult = RuntimeResult.SUCCESS) -> MetricLabels:
    return MetricLabels(
        domain=RuntimeDomain.MCP,
        operation=RuntimeOperation.INVOKE,
        provider_type=ProviderType.BUILTIN,
        protocol_version=ProtocolVersion.MCP_2026_07_28,
        result=result,
    )


class Metrics:
    def __init__(self, *, fail: bool = False, delay_seconds: float = 0) -> None:
        self.samples: list[MetricSample] = []
        self.fail = fail
        self.delay_seconds = delay_seconds

    def write(self, sample: MetricSample) -> None:
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        if self.fail:
            raise RuntimeError("backing observability unavailable")
        self.samples.append(sample)


class Logs:
    def __init__(self, *, fail: bool = False, delay_seconds: float = 0) -> None:
        self.records: list[LogRecord] = []
        self.fail = fail
        self.delay_seconds = delay_seconds

    def write(self, record: LogRecord) -> None:
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        if self.fail:
            raise RuntimeError("backing observability unavailable")
        self.records.append(record)


class BlockingMetrics(Metrics):
    def __init__(self) -> None:
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def write(self, sample: MetricSample) -> None:
        self.started.set()
        self.release.wait()
        self.samples.append(sample)


class BlockingLogs(Logs):
    def __init__(self) -> None:
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def write(self, record: LogRecord) -> None:
        self.started.set()
        self.release.wait()
        self.records.append(record)


class CancelledOnceMetrics(Metrics):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def write(self, sample: MetricSample) -> None:
        self.calls += 1
        if self.calls == 1:
            raise asyncio.CancelledError
        self.samples.append(sample)


class CancelledOnceLogs(Logs):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def write(self, record: LogRecord) -> None:
        self.calls += 1
        if self.calls == 1:
            raise asyncio.CancelledError
        self.records.append(record)


@dataclass(frozen=True)
class LeakyLabels(MetricLabels):
    credential: str
    prompt: str


@dataclass(frozen=True)
class LeakyMetric(MetricSample):
    credential: str
    prompt: str


@dataclass(frozen=True)
class LeakyLog(LogRecord):
    credential: str = "Bearer raw-token"
    prompt: str = "private document"


def test_metric_and_log_types_reject_unsafe_shapes() -> None:
    with pytest.raises(TypeError):
        MetricLabels(
            cast(RuntimeDomain, "tenant-secret"),
            RuntimeOperation.INVOKE,
            ProviderType.BUILTIN,
            ProtocolVersion.MCP_2026_07_28,
            RuntimeResult.SUCCESS,
        )
    for value in (-1, float("inf"), True):
        with pytest.raises((TypeError, ValueError)):
            MetricSample(MetricName.REQUESTS, value, labels())
    with pytest.raises(TypeError):
        MetricSample(cast(MetricName, "secret_metric"), 1, labels())
    with pytest.raises(TypeError):
        MetricSample(MetricName.REQUESTS, 1, cast(MetricLabels, "secret-label"))
    with pytest.raises(TypeError):
        LogRecord(cast(LogEvent, "secret-event"), LogLevel.INFO, labels())
    with pytest.raises(TypeError):
        LogRecord(LogEvent.REQUEST_STARTED, cast(LogLevel, "secret-level"), labels())
    with pytest.raises(TypeError):
        LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, cast(MetricLabels, {}))
    with pytest.raises(TypeError):
        LogRecord(
            LogEvent.REQUEST_STARTED,
            LogLevel.INFO,
            labels(),
            error_code=cast(SafeErrorCode, "secret-code"),
        )
    for count in (0, True):
        with pytest.raises(ValueError):
            LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels(), count=count)
    with pytest.raises(TypeError):
        SafeError(cast(SafeErrorCode, "secret-code"), False, RuntimeResult.FAILED)
    with pytest.raises(TypeError):
        SafeError(SafeErrorCode.INTERNAL_ERROR, cast(bool, 1), RuntimeResult.FAILED)
    with pytest.raises(ValueError):
        SafeError(SafeErrorCode.INTERNAL_ERROR, False, RuntimeResult.SUCCESS)


def test_observations_have_fixed_labels_and_no_free_form_content() -> None:
    metrics = Metrics()
    logs = Logs()
    safe = SafeObservability(metrics, logs)
    try:
        runtime_labels = labels(RuntimeResult.OUTCOME_UNKNOWN)
        assert safe.record_result(runtime_labels)
        assert safe.record_log(
            LogRecord(LogEvent.RECOVERY_OBSERVED, LogLevel.WARNING, runtime_labels)
        )
        assert safe.flush(1)

        payload = json.dumps(
            {
                "metrics": [
                    {
                        "name": sample.name.value,
                        "value": sample.value,
                        "labels": {
                            field.name: getattr(sample.labels, field.name).value
                            for field in fields(sample.labels)
                        },
                    }
                    for sample in metrics.samples
                ],
                "logs": [
                    {
                        "event": record.event.value,
                        "level": record.level.value,
                        "count": record.count,
                        "labels": {
                            field.name: getattr(record.labels, field.name).value
                            for field in fields(record.labels)
                        },
                    }
                    for record in logs.records
                ],
            }
        )
        assert metrics.samples[0].labels.result is RuntimeResult.OUTCOME_UNKNOWN
        assert {field.name for field in fields(metrics.samples[0].labels)} == {
            "domain",
            "operation",
            "provider_type",
            "protocol_version",
            "result",
        }
        assert not any(secret in payload for secret in SECRETS)

        with pytest.raises(TypeError):
            safe.record_metric(cast(MetricSample, "secret-value"))
        with pytest.raises(TypeError):
            safe.record_metric(
                cast(
                    MetricSample,
                    LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()),
                )
            )
        with pytest.raises(TypeError):
            safe.record_log(cast(LogRecord, MetricSample(MetricName.REQUESTS, 1, labels())))
    finally:
        assert safe.shutdown(1)


def test_errors_use_controlled_classes_and_never_exception_text() -> None:
    mappings = (
        (asyncio.CancelledError(), SafeErrorCode.REQUEST_CANCELLED, RuntimeResult.CANCELLED),
        (
            BackpressureError(BackpressureReason.QUEUE_FULL),
            SafeErrorCode.CAPACITY_REJECTED,
            RuntimeResult.REJECTED,
        ),
        (
            QuotaExceededError(retry_after_seconds=1),
            SafeErrorCode.RATE_LIMITED,
            RuntimeResult.REJECTED,
        ),
        (QuotaConflictError(), SafeErrorCode.CONFLICT, RuntimeResult.REJECTED),
        (
            QuotaUnavailableError(),
            SafeErrorCode.DEPENDENCY_UNAVAILABLE,
            RuntimeResult.OUTCOME_UNKNOWN,
        ),
        (TimeoutError("Bearer raw-token"), SafeErrorCode.REQUEST_TIMEOUT, RuntimeResult.FAILED),
        (PermissionError("secret-value"), SafeErrorCode.ACCESS_DENIED, RuntimeResult.REJECTED),
        (ValueError("private document"), SafeErrorCode.INVALID_INPUT, RuntimeResult.REJECTED),
        (
            ConnectionError("cookie-value"),
            SafeErrorCode.DEPENDENCY_UNAVAILABLE,
            RuntimeResult.OUTCOME_UNKNOWN,
        ),
        (
            RuntimeError("Bearer raw-token"),
            SafeErrorCode.INTERNAL_ERROR,
            RuntimeResult.OUTCOME_UNKNOWN,
        ),
    )
    for error, code, result in mappings:
        safe_error = SafeObservability.safe_error(error)
        rendered = repr(safe_error)
        assert safe_error.code is code
        assert safe_error.result is result
        assert not any(secret in rendered for secret in SECRETS)


def test_queue_full_drops_are_nonblocking_and_classified() -> None:
    metrics = BlockingMetrics()
    logs = BlockingLogs()
    safe = SafeObservability(metrics, logs, max_buffer=1)
    try:
        first_metric = MetricSample(MetricName.REQUESTS, 1, labels())
        second_metric = MetricSample(MetricName.OUTCOMES, 1, labels())
        first_log = LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels())
        second_log = LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, labels())

        assert safe.record_metric(first_metric)
        assert metrics.started.wait(1)
        assert safe.record_metric(second_metric)
        assert not safe.record_metric(first_metric)

        assert safe.record_log(first_log)
        assert logs.started.wait(1)
        assert safe.record_log(second_log)
        assert not safe.record_log(first_log)

        stats = safe.snapshot()
        assert stats.dropped_metric_full == 1
        assert stats.dropped_log_full == 1
        assert stats.metric_in_flight == 1
        assert stats.log_in_flight == 1
    finally:
        metrics.release.set()
        logs.release.set()
        assert safe.shutdown(1)


def test_sink_failures_are_classified_without_exception_leakage() -> None:
    metrics = Metrics(fail=True)
    logs = Logs(fail=True)
    safe = SafeObservability(metrics, logs, max_buffer=2)
    try:
        assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
        assert safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()))
        assert safe.flush(1)
        stats = safe.snapshot()
        assert stats.dropped_metric_sink_error == 1
        assert stats.dropped_log_sink_error == 1
        expected_failures = 2
        assert stats.dropped_count == expected_failures
        assert not any(secret in repr(stats) for secret in SECRETS)
    finally:
        assert safe.shutdown(1)


def test_shutdown_and_flush_validate_bounds_and_reject_late_records() -> None:
    metrics = Metrics()
    logs = Logs()
    for max_buffer in (0, True):
        with pytest.raises(ValueError):
            SafeObservability(metrics, logs, max_buffer=cast(int, max_buffer))
    for timeout in (-1, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            SafeObservability(metrics, logs, shutdown_timeout_seconds=cast(float, timeout))

    safe = SafeObservability(metrics, logs, max_buffer=1)
    assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
    assert safe.flush(1)
    assert safe.shutdown(1)
    assert not safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
    assert not safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()))
    stats = safe.snapshot()
    assert stats.dropped_metric_shutdown == 1
    assert stats.dropped_log_shutdown == 1
    assert safe.shutdown(1)


@pytest.mark.asyncio
async def test_slow_sink_does_not_block_event_loop_or_record_calls() -> None:
    metrics = Metrics(delay_seconds=0.25)
    logs = Logs(delay_seconds=0.25)
    safe = SafeObservability(metrics, logs, max_buffer=2)
    heartbeats = 0
    stop_heartbeat = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal heartbeats
        while not stop_heartbeat.is_set():
            heartbeats += 1
            await asyncio.sleep(0.01)

    heartbeat_task = asyncio.create_task(heartbeat())
    started = time.perf_counter()
    try:
        assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
        assert safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()))
        elapsed = time.perf_counter() - started
        await asyncio.sleep(0.08)
        maximum_record_elapsed = 0.1
        minimum_heartbeats = 3
        assert elapsed < maximum_record_elapsed
        assert heartbeats >= minimum_heartbeats
    finally:
        stop_heartbeat.set()
        await heartbeat_task
        assert safe.flush(1)
        assert safe.shutdown(1)
    assert len(metrics.samples) == 1
    assert len(logs.records) == 1


@pytest.mark.asyncio
async def test_hung_sink_never_blocks_calls_and_shutdown_reports_failure() -> None:
    metrics = BlockingMetrics()
    logs = BlockingLogs()
    safe = SafeObservability(metrics, logs, max_buffer=2)
    heartbeats = 0
    stop_heartbeat = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal heartbeats
        while not stop_heartbeat.is_set():
            heartbeats += 1
            await asyncio.sleep(0.01)

    heartbeat_task = asyncio.create_task(heartbeat())
    started = time.perf_counter()
    assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
    assert safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()))
    elapsed = time.perf_counter() - started
    await asyncio.sleep(0.08)
    maximum_record_elapsed = 0.1
    minimum_heartbeats = 3
    assert elapsed < maximum_record_elapsed
    assert heartbeats >= minimum_heartbeats
    assert not safe.flush(0.02)
    assert not safe.shutdown(0.02)
    stop_heartbeat.set()
    await heartbeat_task
    metrics.release.set()
    logs.release.set()
    assert safe.shutdown(1)


def test_cancelled_error_sink_isolated_and_worker_recovers() -> None:
    metrics = CancelledOnceMetrics()
    logs = CancelledOnceLogs()
    safe = SafeObservability(metrics, logs, max_buffer=2)
    try:
        assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
        assert safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()))
        assert safe.flush(1)
        stats = safe.snapshot()
        assert stats.dropped_metric_sink_error == 1
        assert stats.dropped_log_sink_error == 1

        assert safe.record_metric(MetricSample(MetricName.OUTCOMES, 1, labels()))
        assert safe.record_log(LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, labels()))
        assert safe.flush(1)
        assert len(metrics.samples) == 1
        assert len(logs.records) == 1
    finally:
        assert safe.shutdown(1)


def test_exact_observation_types_reject_sensitive_dataclass_subclasses() -> None:
    metrics = Metrics()
    logs = Logs()
    safe = SafeObservability(metrics, logs)
    try:
        unsafe_labels = LeakyLabels(
            RuntimeDomain.MCP,
            RuntimeOperation.INVOKE,
            ProviderType.BUILTIN,
            ProtocolVersion.MCP_2026_07_28,
            RuntimeResult.SUCCESS,
            "Bearer raw-token",
            "private document",
        )
        unsafe_metric = LeakyMetric(
            MetricName.REQUESTS,
            1,
            labels(),
            "Bearer raw-token",
            "private document",
        )
        unsafe_log = LeakyLog(
            LogEvent.REQUEST_STARTED,
            LogLevel.INFO,
            unsafe_labels,
            1,
            None,
            "Bearer raw-token",
            "private document",
        )
        with pytest.raises(TypeError):
            safe.record_metric(unsafe_metric)
        with pytest.raises(TypeError):
            safe.record_metric(MetricSample(MetricName.REQUESTS, 1, unsafe_labels))
        with pytest.raises(TypeError):
            safe.record_log(unsafe_log)
        assert safe.flush(1)
        assert metrics.samples == []
        assert logs.records == []
    finally:
        assert safe.shutdown(1)


def test_context_manager_shuts_down_workers() -> None:
    metrics = Metrics()
    logs = Logs()
    with SafeObservability(metrics, logs) as safe:
        assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
    assert not safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))


def test_idle_workers_snapshot_properties_and_shutdown() -> None:
    metrics = Metrics()
    logs = Logs()
    safe = SafeObservability(metrics, logs)
    time.sleep(0.12)
    assert safe.buffer_size == 0
    assert safe.dropped_count == 0
    assert safe.snapshot().metric_queue_depth == 0
    assert safe.shutdown(1)


def test_empty_worker_exits_only_after_pending_is_drained() -> None:
    assert not SafeObservability._empty_queue_should_exit(True, 1)
    assert not SafeObservability._empty_queue_should_exit(False, 0)
    assert SafeObservability._empty_queue_should_exit(True, 0)


def test_observation_kind_is_fixed_enum() -> None:
    assert ObservationKind.METRIC.value == "metric"
    assert ObservationKind.LOG.value == "log"
