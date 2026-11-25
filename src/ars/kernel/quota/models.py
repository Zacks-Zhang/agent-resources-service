from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

DOMAINS = frozenset({"skill", "mcp", "knowledge", "ontology", "memory", "model"})
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
_MAX_WAIT_SECONDS = 3600.0
_MAX_WINDOW_SECONDS = 31_536_000
_MAX_LEASE_SECONDS = 3600
_MAX_IDENTIFIER_LENGTH = 256
_MAX_CONCURRENCY = 10_000
_MAX_WAITERS = 100_000


class BackpressureReason(StrEnum):
    QUEUE_FULL = "queue_full"
    QUEUE_EMPTY = "queue_empty"
    WAITERS_FULL = "waiters_full"
    WAIT_TIMEOUT = "wait_timeout"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    CLOSED = "closed"


class QuotaOutcome(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    OUTCOME_UNKNOWN = "outcome_unknown"


class QuotaState(StrEnum):
    RESERVED = "reserved"
    COMMITTED = "committed"
    RELEASED = "released"
    OUTCOME_UNKNOWN = "outcome_unknown"


class RuntimeProtectionError(Exception):
    code = "runtime_protection_error"

    def __init__(self) -> None:
        super().__init__(self.code)


class BackpressureError(RuntimeProtectionError):
    code = "backpressure"

    def __init__(
        self, reason: BackpressureReason, *, retry_after_seconds: float | None = None
    ) -> None:
        if retry_after_seconds is not None and (
            not isinstance(retry_after_seconds, (int, float))
            or isinstance(retry_after_seconds, bool)
            or not math.isfinite(retry_after_seconds)
            or retry_after_seconds < 0
        ):
            raise ValueError("retry_after_seconds must be a non-negative number")
        self.reason = reason
        self.retry_after_seconds = retry_after_seconds
        super().__init__()


class QuotaExceededError(RuntimeProtectionError):
    code = "quota_exceeded"

    def __init__(self, *, retry_after_seconds: int) -> None:
        if isinstance(retry_after_seconds, bool) or not isinstance(retry_after_seconds, int):
            raise TypeError("retry_after_seconds must be an integer")
        if retry_after_seconds < 1:
            raise ValueError("retry_after_seconds must be positive")
        self.retry_after_seconds = retry_after_seconds
        super().__init__()


class QuotaConflictError(RuntimeProtectionError):
    code = "quota_conflict"


class QuotaUnavailableError(RuntimeProtectionError):
    code = "quota_unavailable"


@dataclass(frozen=True)
class PartitionKey:
    tenant_id: str
    caller_id: str
    domain: str

    def __post_init__(self) -> None:
        for name in ("tenant_id", "caller_id"):
            value = getattr(self, name)
            if not value or len(value) > _MAX_IDENTIFIER_LENGTH or value.strip() != value:
                raise ValueError(f"{name} must be non-empty, trimmed, and at most 256 characters")
            if _IDENTIFIER.fullmatch(value) is None:
                raise ValueError(f"invalid {name}")
        if self.domain not in DOMAINS:
            raise ValueError("unsupported runtime domain")


@dataclass(frozen=True)
class BulkheadConfig:
    max_concurrency: int
    max_waiters: int
    wait_timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_concurrency, bool)
            or not isinstance(self.max_concurrency, int)
            or isinstance(self.max_waiters, bool)
            or not isinstance(self.max_waiters, int)
        ):
            raise TypeError("bulkhead capacities must be integers")
        if isinstance(self.wait_timeout_seconds, bool) or not isinstance(
            self.wait_timeout_seconds, (int, float)
        ):
            raise TypeError("wait_timeout_seconds must be numeric")
        if not 1 <= self.max_concurrency <= _MAX_CONCURRENCY:
            raise ValueError("max_concurrency must be between 1 and 10000")
        if not 0 <= self.max_waiters <= _MAX_WAITERS:
            raise ValueError("max_waiters must be between 0 and 100000")
        if not 0 < self.wait_timeout_seconds <= _MAX_WAIT_SECONDS:
            raise ValueError("wait_timeout_seconds must be positive and at most one hour")


@dataclass(frozen=True)
class BulkheadStats:
    in_flight: int
    waiters: int


@dataclass(frozen=True)
class QuotaCommand:
    partition: PartitionKey
    request_id: UUID
    units: int
    limit: int
    window_seconds: int
    lease_seconds: int

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, UUID):
            raise ValueError("request_id must be a UUID")
        for name in ("units", "limit", "window_seconds", "lease_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
        if not 1 <= self.units <= self.limit <= 2**63 - 1:
            raise ValueError("quota must satisfy 1 <= units <= limit")
        if not 1 <= self.window_seconds <= _MAX_WINDOW_SECONDS:
            raise ValueError("window_seconds is out of range")
        if not 1 <= self.lease_seconds <= _MAX_LEASE_SECONDS:
            raise ValueError("lease_seconds must be between 1 and 3600")


@dataclass(frozen=True)
class QuotaReservation:
    partition: PartitionKey
    request_id: UUID
    units: int
    state: QuotaState
    expires_at: datetime
    outcome: QuotaOutcome | None = None


@dataclass(frozen=True)
class QuotaCharge:
    partition: PartitionKey
    request_id: UUID
    units: int
    outcome: QuotaOutcome
    window_start: datetime
    charged_at: datetime
