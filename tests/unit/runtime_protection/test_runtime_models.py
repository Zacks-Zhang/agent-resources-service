from __future__ import annotations

from typing import cast
from uuid import UUID, uuid4

import pytest

from ars.kernel.quota import (
    BackpressureError,
    BackpressureReason,
    BulkheadConfig,
    PartitionKey,
    QuotaCommand,
    QuotaExceededError,
)


def test_partition_and_bulkhead_validation() -> None:
    key = PartitionKey("tenant-1", "caller-1", "mcp")
    default_wait = 30.0
    assert BulkheadConfig(1, 1).wait_timeout_seconds == default_wait

    for tenant, caller, domain in (
        ("", "caller", "mcp"),
        (" tenant", "caller", "mcp"),
        ("tenant", "bad caller", "mcp"),
        ("tenant", "caller", "other"),
    ):
        with pytest.raises(ValueError):
            PartitionKey(tenant, caller, domain)

    for values in ((0, 0, 1.0), (1, -1, 1.0), (1, 1, 0.0), (1, 1, 3601.0)):
        with pytest.raises(ValueError):
            BulkheadConfig(*values)
    for values in (
        (cast(int, True), 0, 1.0),
        (1, cast(int, False), 1.0),
        (1, 0, cast(float, True)),
    ):
        with pytest.raises(TypeError):
            BulkheadConfig(*values)
    assert key.domain == "mcp"


def test_quota_command_validation_and_safe_errors() -> None:
    key = PartitionKey("tenant-1", "caller-1", "skill")
    valid = QuotaCommand(key, uuid4(), 2, 5, 60, 30)
    expected_units = 2
    assert valid.units == expected_units

    with pytest.raises(ValueError):
        QuotaCommand(key, cast(UUID, "not-a-uuid"), 1, 1, 60, 30)
    for values in ((0, 5, 60, 30), (6, 5, 60, 30), (1, 5, 0, 30), (1, 5, 60, 0)):
        units, limit, window, lease = values
        with pytest.raises(ValueError):
            QuotaCommand(key, uuid4(), units, limit, window, lease)
    for values in (
        (cast(int, True), 5, 60, 30),
        (cast(int, 1.0), 5, 60, 30),
        (1, cast(int, 5.0), 60, 30),
        (1, 5, cast(int, True), 30),
        (1, 5, 60, cast(int, 30.0)),
    ):
        units, limit, window, lease = values
        with pytest.raises(TypeError):
            QuotaCommand(key, uuid4(), units, limit, window, lease)

    with pytest.raises(ValueError):
        BackpressureError(BackpressureReason.QUEUE_FULL, retry_after_seconds=-1)
    with pytest.raises(ValueError):
        QuotaExceededError(retry_after_seconds=0)
    with pytest.raises(TypeError):
        QuotaExceededError(retry_after_seconds=cast(int, 1.5))
    error = BackpressureError(BackpressureReason.QUEUE_FULL, retry_after_seconds=1)
    assert str(error) == "backpressure"
    assert error.reason is BackpressureReason.QUEUE_FULL
