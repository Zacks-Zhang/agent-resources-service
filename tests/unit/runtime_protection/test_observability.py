from __future__ import annotations

import asyncio
import json
from typing import cast

import pytest

from ars.kernel.observability import (
    LogEvent,
    LogLevel,
    LogRecord,
    MetricLabels,
    MetricName,
    MetricSample,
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
    def __init__(self, *, fail: bool = False) -> None:
        self.samples: list[MetricSample] = []
        self.fail = fail

    def write(self, sample: MetricSample) -> None:
        if self.fail:
            raise RuntimeError("backing observability unavailable")
        self.samples.append(sample)


class Logs:
    def __init__(self, *, fail: bool = False) -> None:
        self.records: list[LogRecord] = []
        self.fail = fail

    def write(self, record: LogRecord) -> None:
        if self.fail:
            raise RuntimeError("backing observability unavailable")
        self.records.append(record)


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
    runtime_labels = labels(RuntimeResult.OUTCOME_UNKNOWN)
    assert safe.record_result(runtime_labels)
    assert safe.record_log(LogRecord(LogEvent.RECOVERY_OBSERVED, LogLevel.WARNING, runtime_labels))

    payload = json.dumps(
        {
            "metrics": [
                {
                    "name": sample.name.value,
                    "value": sample.value,
                    "labels": {key: value.value for key, value in vars(sample.labels).items()},
                }
                for sample in metrics.samples
            ],
            "logs": [
                {
                    "event": record.event.value,
                    "level": record.level.value,
                    "count": record.count,
                    "labels": {key: value.value for key, value in vars(record.labels).items()},
                }
                for record in logs.records
            ],
        }
    )
    assert metrics.samples[0].labels.result is RuntimeResult.OUTCOME_UNKNOWN
    assert set(vars(metrics.samples[0].labels)) == {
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


def test_bounded_buffer_drops_without_raising_then_can_recover() -> None:
    metrics = Metrics(fail=True)
    logs = Logs(fail=True)
    safe = SafeObservability(metrics, logs, max_buffer=1)
    first = MetricSample(MetricName.REQUESTS, 1, labels())
    second = MetricSample(MetricName.REQUESTS, 1, labels())
    assert not safe.record_metric(first)
    assert safe.buffer_size == 1
    assert not safe.record_metric(second)
    assert safe.dropped_count == 1

    metrics.fail = False
    safe.flush()
    assert safe.buffer_size == 0
    assert len(metrics.samples) == 1

    with pytest.raises(ValueError):
        SafeObservability(metrics, logs, max_buffer=0)


def test_failing_sink_does_not_block_healthy_sink() -> None:
    metrics = Metrics()
    logs = Logs(fail=True)
    safe = SafeObservability(metrics, logs, max_buffer=1)
    assert not safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels()))
    assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
    assert len(metrics.samples) == 1
    assert safe.buffer_size == 1

    logs.fail = False
    safe.flush()
    assert len(logs.records) == 1
    assert safe.buffer_size == 0

    metrics.fail = True
    safe.record_log(LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, labels()))
    expected_records = 2
    assert len(logs.records) == expected_records
    assert safe.buffer_size == 0
    assert not safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels()))
    metrics.fail = False
    safe.flush()
    assert safe.buffer_size == 0
    assert len(metrics.samples) == expected_records


def test_full_buffer_retries_before_dropping_after_sink_recovers() -> None:
    metrics = Metrics(fail=True)
    logs = Logs()
    safe = SafeObservability(metrics, logs, max_buffer=1)
    first = MetricSample(MetricName.REQUESTS, 1, labels())
    second = MetricSample(MetricName.OUTCOMES, 1, labels())
    assert not safe.record_metric(first)
    metrics.fail = False
    assert safe.record_metric(second)
    assert metrics.samples == [first, second]
    assert safe.dropped_count == 0

    log_first = LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, labels())
    log_second = LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, labels())
    logs.fail = True
    assert not safe.record_log(log_first)
    logs.fail = False
    assert safe.record_log(log_second)
    assert logs.records == [log_first, log_second]
