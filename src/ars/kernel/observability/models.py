from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum


class RuntimeDomain(StrEnum):
    SKILL = "skill"
    MCP = "mcp"
    KNOWLEDGE = "knowledge"
    ONTOLOGY = "ontology"
    MEMORY = "memory"
    MODEL = "model"


class RuntimeOperation(StrEnum):
    READ = "read"
    LIST = "list"
    WRITE = "write"
    INVOKE = "invoke"
    STREAM = "stream"
    TASK = "task"
    HEALTH = "health"


class ProviderType(StrEnum):
    BUILTIN = "builtin"
    L1 = "l1"
    L2 = "l2"
    DATABASE = "database"


class ProtocolVersion(StrEnum):
    REST_V1 = "rest_v1"
    EVENTS_V1 = "events_v1"
    MCP_2026_07_28 = "mcp_2026-07-28"


class RuntimeResult(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REJECTED = "rejected"
    OUTCOME_UNKNOWN = "outcome_unknown"


class MetricName(StrEnum):
    REQUESTS = "runtime_requests_total"
    OUTCOMES = "runtime_outcomes_total"
    IN_FLIGHT = "runtime_in_flight"
    QUEUE_DEPTH = "runtime_queue_depth"
    WAITERS = "runtime_waiters"
    REJECTIONS = "runtime_rejections_total"
    LEASE_LOSSES = "runtime_lease_losses_total"
    DROPPED_OBSERVATIONS = "runtime_dropped_observations_total"


class LogEvent(StrEnum):
    REQUEST_STARTED = "runtime_request_started"
    REQUEST_FINISHED = "runtime_request_finished"
    ADMISSION_REJECTED = "runtime_admission_rejected"
    QUOTA_EXCEEDED = "runtime_quota_exceeded"
    RECOVERY_OBSERVED = "runtime_recovery_observed"
    OBSERVATION_DROPPED = "runtime_observation_dropped"


class LogLevel(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ObservationKind(StrEnum):
    METRIC = "metric"
    LOG = "log"


class SafeErrorCode(StrEnum):
    CAPACITY_REJECTED = "capacity_rejected"
    RATE_LIMITED = "rate_limited"
    CONFLICT = "conflict"
    REQUEST_TIMEOUT = "request_timeout"
    REQUEST_CANCELLED = "request_cancelled"
    ACCESS_DENIED = "access_denied"
    INVALID_INPUT = "invalid_input"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    INTERNAL_ERROR = "internal_error"


@dataclass(frozen=True, slots=True)
class MetricLabels:
    domain: RuntimeDomain
    operation: RuntimeOperation
    provider_type: ProviderType
    protocol_version: ProtocolVersion
    result: RuntimeResult

    def __post_init__(self) -> None:
        for name, expected in (
            ("domain", RuntimeDomain),
            ("operation", RuntimeOperation),
            ("provider_type", ProviderType),
            ("protocol_version", ProtocolVersion),
            ("result", RuntimeResult),
        ):
            if not isinstance(getattr(self, name), expected):
                raise TypeError(f"{name} must be a controlled enum")


@dataclass(frozen=True, slots=True)
class MetricSample:
    name: MetricName
    value: int | float
    labels: MetricLabels

    def __post_init__(self) -> None:
        if not isinstance(self.name, MetricName) or not isinstance(self.labels, MetricLabels):
            raise TypeError("metric name and labels must be controlled types")
        if isinstance(self.value, bool) or not isinstance(self.value, (int, float)):
            raise TypeError("metric value must be numeric")
        if not math.isfinite(self.value) or self.value < 0:
            raise ValueError("metric value must be finite and non-negative")


@dataclass(frozen=True, slots=True)
class LogRecord:
    event: LogEvent
    level: LogLevel
    labels: MetricLabels
    count: int = 1
    error_code: SafeErrorCode | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.event, LogEvent) or not isinstance(self.level, LogLevel):
            raise TypeError("log event and level must be controlled enums")
        if not isinstance(self.labels, MetricLabels):
            raise TypeError("log labels must be controlled")
        if self.error_code is not None and not isinstance(self.error_code, SafeErrorCode):
            raise TypeError("log error code must be controlled")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count < 1:
            raise ValueError("log count must be positive")


@dataclass(frozen=True, slots=True)
class SafeError:
    code: SafeErrorCode
    retryable: bool
    result: RuntimeResult

    def __post_init__(self) -> None:
        if not isinstance(self.code, SafeErrorCode) or not isinstance(self.result, RuntimeResult):
            raise TypeError("safe error fields must be controlled enums")
        if not isinstance(self.retryable, bool):
            raise TypeError("safe error retryable must be boolean")
        if self.result is RuntimeResult.SUCCESS:
            raise ValueError("an error cannot be classified as success")


@dataclass(frozen=True, slots=True)
class ObservabilityStats:
    metric_queue_depth: int
    log_queue_depth: int
    metric_in_flight: int
    log_in_flight: int
    dropped_metric_full: int
    dropped_log_full: int
    dropped_metric_sink_error: int
    dropped_log_sink_error: int
    dropped_metric_shutdown: int
    dropped_log_shutdown: int

    @property
    def dropped_count(self) -> int:
        return (
            self.dropped_metric_full
            + self.dropped_log_full
            + self.dropped_metric_sink_error
            + self.dropped_log_sink_error
            + self.dropped_metric_shutdown
            + self.dropped_log_shutdown
        )
