from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from pytest_bdd import given, scenario, then, when
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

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
    SafeObservability,
)
from ars.kernel.quota import (
    BackpressureError,
    BackpressureReason,
    BoundedStreamQueue,
    BulkheadConfig,
    PartitionBulkhead,
    PartitionKey,
    QuotaCommand,
    QuotaExceededError,
    QuotaGuard,
    QuotaOutcome,
    QuotaRepository,
    QuotaReservation,
    QuotaState,
)

FEATURE = str(
    Path(__file__).resolve().parents[3] / "features" / "kernel" / "runtime_protection.feature"
)


@pytest.fixture
def bdd_state() -> dict[str, Any]:
    return {}


@scenario(FEATURE, "A saturated caller cannot exhaust another caller or domain")
def test_partition_isolation_scenario() -> None:
    pass


@scenario(FEATURE, "Partition admission is bounded and fair")
def test_bounded_fair_admission_scenario() -> None:
    pass


@scenario(FEATURE, "A slow consumer applies bounded backpressure")
def test_slow_consumer_scenario() -> None:
    pass


@scenario(FEATURE, "PostgreSQL is the quota source of truth")
def test_postgres_quota_scenario() -> None:
    pass


@scenario(FEATURE, "Runtime observations are bounded and redacted")
def test_redacted_observability_scenario() -> None:
    pass


@scenario(FEATURE, "Observation pressure cannot fail a resource call")
def test_observation_pressure_scenario() -> None:
    pass


@scenario(FEATURE, "Slow and hung observation sinks cannot block resource calls")
def test_nonblocking_observability_scenario() -> None:
    pass


@scenario(FEATURE, "A cancelled sink error is isolated from dispatcher shutdown")
def test_cancelled_sink_error_scenario() -> None:
    pass


@scenario(FEATURE, "Observation payloads enforce exact controlled types")
def test_observation_type_boundary_scenario() -> None:
    pass


@scenario(FEATURE, "Quota guard shutdown fences observer scheduling")
def test_observer_close_fence_scenario() -> None:
    pass


@scenario(
    FEATURE,
    "Operations runbook starts PostgreSQL before integration and waits for readiness",
)
def test_operations_runbook_startup_order_scenario() -> None:
    pass


@scenario(
    FEATURE,
    "Migration runbook documents container and host network namespaces",
)
def test_migration_runbook_scenario() -> None:
    pass


def _key(caller: str = "caller-1", domain: str = "mcp") -> PartitionKey:
    return PartitionKey("tenant-1", caller, domain)


@given("independent caller and domain partitions with bounded bulkheads")
def bounded_partitions(bdd_state: dict[str, Any]) -> None:
    bdd_state["bulkhead"] = PartitionBulkhead(BulkheadConfig(max_concurrency=1, max_waiters=0))


@when("one caller saturates every capacity and waiter of its partition")
def saturate_partition(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        bulkhead: PartitionBulkhead = bdd_state["bulkhead"]
        bdd_state["held"] = await bulkhead.enter(_key())
        try:
            await bulkhead.enter(_key())
        except BackpressureError as error:
            bdd_state["error"] = error

    asyncio.run(run())


@then("the saturated partition reports queue_full")
def saturated_partition_reports_full(bdd_state: dict[str, Any]) -> None:
    assert bdd_state["error"].reason is BackpressureReason.QUEUE_FULL


@then("another caller and another domain continue without waiting")
def other_partitions_continue(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        bulkhead: PartitionBulkhead = bdd_state["bulkhead"]
        other_caller = await bulkhead.enter(_key(caller="caller-2"))
        other_caller.release()
        other_domain = await bulkhead.enter(_key(domain="model"))
        other_domain.release()
        bdd_state["held"].release()

    asyncio.run(run())


@given("a partition bulkhead with one execution slot and two waiter slots")
def fair_bulkhead(bdd_state: dict[str, Any]) -> None:
    bdd_state["bulkhead"] = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=2, wait_timeout_seconds=1)
    )


@when("two callers contend for the same partition while cancellation and deadlines occur")
def contending_waiters(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        bulkhead: PartitionBulkhead = bdd_state["bulkhead"]
        held = await bulkhead.enter(_key())
        admitted: list[int] = []

        async def waiter(number: int) -> None:
            lease = await bulkhead.enter(_key())
            admitted.append(number)
            lease.release()

        first = asyncio.create_task(waiter(0))
        second = asyncio.create_task(waiter(1))
        await asyncio.sleep(0)
        try:
            await bulkhead.enter(_key())
        except BackpressureError as error:
            bdd_state["bounded_error"] = error
        loop = asyncio.get_running_loop()
        with pytest.raises(BackpressureError):
            await bulkhead.enter(_key(), deadline=loop.time() - 1)
        held.release()
        await asyncio.gather(first, second)

        held_again = await bulkhead.enter(_key())
        canceled = asyncio.create_task(bulkhead.enter(_key()))
        await asyncio.sleep(0)
        canceled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await canceled
        held_again.release()
        bdd_state["admitted"] = admitted

    asyncio.run(run())


@then("waiters are admitted in arrival order at most once")
def waiters_fifo(bdd_state: dict[str, Any]) -> None:
    bulkhead: PartitionBulkhead = bdd_state["bulkhead"]
    assert bdd_state["admitted"] == [0, 1]
    assert bulkhead.stats(_key()).in_flight == 0
    assert bulkhead.stats(_key()).waiters == 0


@then("the waiter bound is never exceeded")
def waiter_bound(bdd_state: dict[str, Any]) -> None:
    assert bdd_state["bounded_error"].reason is BackpressureReason.QUEUE_FULL


@then("cancellation and release leave no in-flight slot or waiter behind")
def no_bulkhead_leak(bdd_state: dict[str, Any]) -> None:
    bulkhead: PartitionBulkhead = bdd_state["bulkhead"]
    assert bulkhead.stats(_key()).in_flight == 0
    assert bulkhead.stats(_key()).waiters == 0


@given("a stream queue with bounded item and waiter capacity")
def bounded_stream(bdd_state: dict[str, Any]) -> None:
    bdd_state["stream"] = BoundedStreamQueue[int](max_items=2, max_waiters=1)


@when("a producer bursts while the consumer is slow")
def burst_stream(bdd_state: dict[str, Any]) -> None:
    queue: BoundedStreamQueue[int] = bdd_state["stream"]
    queue.put_nowait(1)
    queue.put_nowait(2)
    try:
        queue.put_nowait(3)
    except BackpressureError as error:
        bdd_state["stream_error"] = error


@then("excess puts fail explicitly without growing memory")
def stream_bounded(bdd_state: dict[str, Any]) -> None:
    queue: BoundedStreamQueue[int] = bdd_state["stream"]
    assert bdd_state["stream_error"].reason is BackpressureReason.QUEUE_FULL
    expected_items = 2
    assert queue.size == expected_items


@then("a timed out or cancelled put leaves no waiter behind")
def timed_out_stream_waiter(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        queue: BoundedStreamQueue[int] = bdd_state["stream"]
        with pytest.raises(BackpressureError):
            await queue.put(4, timeout_seconds=0.001)

    asyncio.run(run())
    queue: BoundedStreamQueue[int] = bdd_state["stream"]
    assert queue.waiter_count == 0


@given("PostgreSQL quota facts and an optional volatile accelerator")
def quota_facts(quota_postgres: Any, bdd_state: dict[str, Any]) -> None:
    del quota_postgres
    suffix = uuid4().hex
    bdd_state["partition"] = PartitionKey(f"tenant-{suffix}", f"caller-{suffix}", "knowledge")


@when("concurrent workers reserve against one window and one worker crashes")
def concurrent_quota_workers(quota_postgres: Any, bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        url = quota_postgres.application_url
        engine = create_async_engine(url, poolclass=NullPool)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        partition: PartitionKey = bdd_state["partition"]
        commands = [
            QuotaCommand(partition, uuid4(), 2, 3, 60, 1),
            QuotaCommand(partition, uuid4(), 2, 3, 60, 1),
        ]

        async def worker(command: QuotaCommand) -> Any:
            async with factory() as session, session.begin():
                await _scope(session, partition)
                return await QuotaRepository(session).reserve(command)

        try:
            bdd_state["workers"] = await asyncio.gather(*(worker(c) for c in commands))
            await asyncio.sleep(1.05)
            async with factory() as session, session.begin():
                await _scope(session, partition)
                recovery_probe = QuotaCommand(partition, uuid4(), 1, 3, 60, 1)
                bdd_state["recovery_probe"] = await QuotaRepository(session).reserve(recovery_probe)
        finally:
            await engine.dispose()

    asyncio.run(run())


@then("committed charges plus active reservations never exceed the quota")
def authoritative_quota_bound(bdd_state: dict[str, Any]) -> None:
    accepted = [result for result in bdd_state["workers"] if result is not None]
    expected_workers = 1
    expected_units = 2
    assert len(accepted) == expected_workers
    assert accepted[0].units == expected_units


@then("accelerator state never replaces the authoritative database decision")
def accelerator_cannot_override_database(quota_postgres: Any, bdd_state: dict[str, Any]) -> None:
    class AllowAll:
        async def precheck(self, command: QuotaCommand) -> bool:
            return True

        async def observe(self, command: QuotaCommand) -> None:
            return

    async def run() -> None:
        partition: PartitionKey = bdd_state["partition"]
        engine = create_async_engine(quota_postgres.administrator_url, poolclass=NullPool)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with factory() as session, session.begin():
                await _scope(session, partition)
                rows = await session.execute(
                    text(
                        "SELECT units, outcome FROM kernel_quota.quota_charges "
                        "WHERE tenant_id = :tenant_id AND caller_id = :caller_id"
                    ),
                    {"tenant_id": partition.tenant_id, "caller_id": partition.caller_id},
                )
                charges = rows.mappings().all()
        finally:
            await engine.dispose()
        assert [(row["units"], row["outcome"]) for row in charges] == [(2, "outcome_unknown")]

        class Store:
            async def reserve(self, command: QuotaCommand) -> None:
                return None

            async def settle(self, reservation: Any, outcome: QuotaOutcome) -> Any:
                raise AssertionError("settle must not be reached")

            async def release(self, reservation: Any) -> Any:
                raise AssertionError("release must not be reached")

        with pytest.raises(QuotaExceededError):
            await QuotaGuard(Store(), AllowAll()).reserve(
                QuotaCommand(partition, uuid4(), 1, 3, 60, 1)
            )

    asyncio.run(run())


@then("an expired in-flight reservation recovers as outcome_unknown and is charged")
def recovered_as_unknown(bdd_state: dict[str, Any]) -> None:
    assert bdd_state["recovery_probe"].units == 1


async def _scope(session: AsyncSession, partition: PartitionKey) -> None:
    await session.execute(
        text("SELECT set_config('app.tenant_id', :value, true)"),
        {"value": partition.tenant_id},
    )
    await session.execute(
        text("SELECT set_config('app.caller_id', :value, true)"),
        {"value": partition.caller_id},
    )


class _Metrics:
    def __init__(self) -> None:
        self.samples: list[MetricSample] = []

    def write(self, sample: MetricSample) -> None:
        self.samples.append(sample)


class _Logs:
    def __init__(self) -> None:
        self.records: list[LogRecord] = []

    def write(self, record: LogRecord) -> None:
        self.records.append(record)


class _BlockingMetrics:
    def __init__(self) -> None:
        self.samples: list[MetricSample] = []
        self.started = threading.Event()
        self.release = threading.Event()

    def write(self, sample: MetricSample) -> None:
        self.started.set()
        self.release.wait()
        self.samples.append(sample)


class _BlockingLogs:
    def __init__(self) -> None:
        self.records: list[LogRecord] = []
        self.started = threading.Event()
        self.release = threading.Event()

    def write(self, record: LogRecord) -> None:
        self.started.set()
        self.release.wait()
        self.records.append(record)


class _CancelledOnceMetrics(_Metrics):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def write(self, sample: MetricSample) -> None:
        self.calls += 1
        if self.calls == 1:
            raise asyncio.CancelledError
        self.samples.append(sample)


class _CancelledOnceLogs(_Logs):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def write(self, record: LogRecord) -> None:
        self.calls += 1
        if self.calls == 1:
            raise asyncio.CancelledError
        self.records.append(record)


@dataclass(frozen=True)
class _LeakyLabels(MetricLabels):
    credential: str
    prompt: str


@dataclass(frozen=True)
class _LeakyMetric(MetricSample):
    credential: str
    prompt: str


@dataclass(frozen=True)
class _LeakyLog(LogRecord):
    credential: str = "Bearer raw-token"
    prompt: str = "private document"


class _BlockingObserverStore:
    def __init__(self, result: QuotaReservation) -> None:
        self.result = result
        self.started = asyncio.Event()
        self.release_event = asyncio.Event()

    async def reserve(self, command: QuotaCommand) -> QuotaReservation | None:
        self.started.set()
        await self.release_event.wait()
        return self.result

    async def settle(
        self, reservation: QuotaReservation, outcome: QuotaOutcome
    ) -> QuotaReservation:
        return reservation

    async def release(self, reservation: QuotaReservation) -> QuotaReservation:
        return reservation


class _CountingAccelerator:
    def __init__(self) -> None:
        self.observed = 0

    async def precheck(self, command: QuotaCommand) -> bool:
        return True

    async def observe(self, command: QuotaCommand) -> None:
        self.observed += 1


def _labels(result: RuntimeResult) -> MetricLabels:
    return MetricLabels(
        RuntimeDomain.MCP,
        RuntimeOperation.INVOKE,
        ProviderType.BUILTIN,
        ProtocolVersion.MCP_2026_07_28,
        result,
    )


@given("a safe observability adapter and inputs containing credentials and user content")
def safe_adapter(bdd_state: dict[str, Any]) -> None:
    bdd_state["metrics"] = _Metrics()
    bdd_state["logs"] = _Logs()
    bdd_state["safe"] = SafeObservability(bdd_state["metrics"], bdd_state["logs"])
    bdd_state["unsafe_values"] = (
        "Bearer raw-token",
        "secret-value",
        "cookie-value",
        "prompt=private-document",
    )
    bdd_state["safe_errors"] = []


@when("successes, failures, cancellations, rejections, and outcome_unknown are recorded")
def record_runtime_results(bdd_state: dict[str, Any]) -> None:
    safe: SafeObservability = bdd_state["safe"]
    for result in RuntimeResult:
        safe.record_result(_labels(result))
        safe.record_log(LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, _labels(result)))
    for unsafe in bdd_state["unsafe_values"]:
        with pytest.raises(TypeError):
            safe.record_metric(cast(MetricSample, unsafe))
        with pytest.raises(TypeError):
            safe.record_log(cast(LogRecord, unsafe))
        bdd_state["safe_errors"].append(SafeObservability.safe_error(RuntimeError(unsafe)))
    assert safe.flush(1)


@then("metric labels contain only the fixed low-cardinality allowlist")
def labels_are_bounded(bdd_state: dict[str, Any]) -> None:
    expected = {"domain", "operation", "provider_type", "protocol_version", "result"}
    for sample in bdd_state["metrics"].samples:
        assert {field.name for field in fields(sample.labels)} == expected


@then(
    "tokens, secrets, authorization values, cookies, prompts, documents, and user "
    "content never appear"
)
def observations_are_redacted(bdd_state: dict[str, Any]) -> None:
    payload = json.dumps(
        repr(
            (
                bdd_state["metrics"].samples,
                bdd_state["logs"].records,
                bdd_state["safe_errors"],
            )
        )
    )
    for sensitive in ("Bearer", "token", "secret", "cookie", "prompt", "document"):
        assert sensitive not in payload


@then("outcome_unknown is never counted as success")
def unknown_not_success(bdd_state: dict[str, Any]) -> None:
    unknown = next(
        sample
        for sample in bdd_state["metrics"].samples
        if sample.labels.result is RuntimeResult.OUTCOME_UNKNOWN
    )
    assert unknown.labels.result is not RuntimeResult.SUCCESS
    assert bdd_state["safe"].shutdown(1)


@given("a full bounded observation buffer")
def full_observation_buffer(bdd_state: dict[str, Any]) -> None:
    bdd_state["pressure_metrics"] = _BlockingMetrics()
    bdd_state["pressure_logs"] = _BlockingLogs()
    bdd_state["pressure_safe"] = SafeObservability(
        bdd_state["pressure_metrics"], bdd_state["pressure_logs"], max_buffer=1
    )
    bdd_state["pressure_bulkhead"] = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=0)
    )


@when("more runtime observations arrive")
def observability_pressure(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        safe: SafeObservability = bdd_state["pressure_safe"]
        metrics: _BlockingMetrics = bdd_state["pressure_metrics"]
        logs: _BlockingLogs = bdd_state["pressure_logs"]
        bulkhead: PartitionBulkhead = bdd_state["pressure_bulkhead"]
        lease = await bulkhead.enter(_key())
        try:
            sample = MetricSample(MetricName.OUTCOMES, 1, _labels(RuntimeResult.SUCCESS))
            safe.record_metric(sample)
            assert await asyncio.to_thread(metrics.started.wait, 1)
            safe.record_metric(sample)
            bdd_state["metric_overflow"] = safe.record_metric(sample)
            safe.record_log(
                LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, _labels(RuntimeResult.SUCCESS))
            )
            assert await asyncio.to_thread(logs.started.wait, 1)
            safe.record_log(
                LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, _labels(RuntimeResult.SUCCESS))
            )
            bdd_state["log_overflow"] = safe.record_log(
                LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, _labels(RuntimeResult.SUCCESS))
            )
            bdd_state["protected_result"] = "succeeded"
        finally:
            lease.release()

    asyncio.run(run())


@then("the resource call remains successful")
def resource_call_unaffected(bdd_state: dict[str, Any]) -> None:
    assert bdd_state["protected_result"] == "succeeded"
    expected_drops = 2
    assert bdd_state["pressure_safe"].dropped_count == expected_drops


@then("only the bounded dropped counter increases")
def only_dropped_counter(bdd_state: dict[str, Any]) -> None:
    metrics: _BlockingMetrics = bdd_state["pressure_metrics"]
    logs: _BlockingLogs = bdd_state["pressure_logs"]
    metrics.release.set()
    logs.release.set()
    safe: SafeObservability = bdd_state["pressure_safe"]
    assert safe.flush(1)
    stats = safe.snapshot()
    assert not bdd_state["metric_overflow"]
    assert not bdd_state["log_overflow"]
    assert stats.dropped_metric_full == 1
    assert stats.dropped_log_full == 1
    expected_kinds = 2
    assert stats.dropped_count == expected_kinds
    assert safe.shutdown(1)


@given("an observability adapter with blocking metric and log sinks")
def blocking_observability(bdd_state: dict[str, Any]) -> None:
    bdd_state["blocking_metrics"] = _BlockingMetrics()
    bdd_state["blocking_logs"] = _BlockingLogs()
    bdd_state["blocking_safe"] = SafeObservability(
        bdd_state["blocking_metrics"],
        bdd_state["blocking_logs"],
        max_buffer=2,
    )
    bdd_state["blocking_bulkhead"] = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=0)
    )


@when("a protected call records observations while a heartbeat runs")
def protected_call_with_blocked_sinks(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        safe: SafeObservability = bdd_state["blocking_safe"]
        bulkhead: PartitionBulkhead = bdd_state["blocking_bulkhead"]
        heartbeats = 0
        stop = asyncio.Event()

        async def heartbeat() -> None:
            nonlocal heartbeats
            while not stop.is_set():
                heartbeats += 1
                await asyncio.sleep(0.01)

        heartbeat_task = asyncio.create_task(heartbeat())
        lease = await bulkhead.enter(_key())
        started = time.perf_counter()
        try:
            safe.record_metric(MetricSample(MetricName.REQUESTS, 1, _labels(RuntimeResult.SUCCESS)))
            safe.record_log(
                LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, _labels(RuntimeResult.SUCCESS))
            )
            bdd_state["record_elapsed"] = time.perf_counter() - started
            await asyncio.sleep(0.08)
        finally:
            stop.set()
            await heartbeat_task
            lease.release()
        bdd_state["heartbeats"] = heartbeats

    asyncio.run(run())


@then("record calls return within the nonblocking budget")
def record_calls_nonblocking(bdd_state: dict[str, Any]) -> None:
    maximum_elapsed = 0.1
    assert bdd_state["record_elapsed"] < maximum_elapsed


@then("the event loop heartbeat advances while the sinks remain blocked")
def event_loop_heartbeat_advances(bdd_state: dict[str, Any]) -> None:
    minimum_heartbeats = 3
    assert bdd_state["heartbeats"] >= minimum_heartbeats


@when("both observation queues fill past their bounds")
def fill_observation_queues(bdd_state: dict[str, Any]) -> None:
    metrics: _BlockingMetrics = bdd_state["blocking_metrics"]
    logs: _BlockingLogs = bdd_state["blocking_logs"]
    safe: SafeObservability = bdd_state["blocking_safe"]
    assert metrics.started.wait(1)
    assert logs.started.wait(1)
    metric = MetricSample(MetricName.OUTCOMES, 1, _labels(RuntimeResult.SUCCESS))
    log = LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, _labels(RuntimeResult.SUCCESS))
    assert safe.record_metric(metric)
    assert safe.record_metric(metric)
    bdd_state["metric_overflow"] = safe.record_metric(metric)
    assert safe.record_log(log)
    assert safe.record_log(log)
    bdd_state["log_overflow"] = safe.record_log(log)


@then("overflow observations are classified as queue_full drops")
def overflow_classified(bdd_state: dict[str, Any]) -> None:
    safe: SafeObservability = bdd_state["blocking_safe"]
    stats = safe.snapshot()
    assert not bdd_state["metric_overflow"]
    assert not bdd_state["log_overflow"]
    assert stats.dropped_metric_full == 1
    assert stats.dropped_log_full == 1


@when("the blocking sinks are released")
def release_blocking_sinks(bdd_state: dict[str, Any]) -> None:
    bdd_state["blocking_metrics"].release.set()
    bdd_state["blocking_logs"].release.set()


@then("queued observations drain and bounded shutdown completes")
def drain_and_shutdown(bdd_state: dict[str, Any]) -> None:
    safe: SafeObservability = bdd_state["blocking_safe"]
    assert safe.flush(1)
    assert safe.shutdown(1)
    stats = safe.snapshot()
    assert stats.metric_queue_depth == 0
    assert stats.log_queue_depth == 0
    assert stats.metric_in_flight == 0
    assert stats.log_in_flight == 0


@given("metric and log sinks fail their first write with asyncio.CancelledError")
def cancelled_sinks(bdd_state: dict[str, Any]) -> None:
    metrics = _CancelledOnceMetrics()
    logs = _CancelledOnceLogs()
    bdd_state["cancel_metrics"] = metrics
    bdd_state["cancel_logs"] = logs
    bdd_state["cancel_safe"] = SafeObservability(metrics, logs, max_buffer=2)


@when("a later observation is enqueued")
def later_observation(bdd_state: dict[str, Any]) -> None:
    safe: SafeObservability = bdd_state["cancel_safe"]
    label = _labels(RuntimeResult.SUCCESS)
    assert safe.record_metric(MetricSample(MetricName.REQUESTS, 1, label))
    assert safe.record_log(LogRecord(LogEvent.REQUEST_STARTED, LogLevel.INFO, label))
    assert safe.flush(1)
    bdd_state["cancel_stats"] = safe.snapshot()
    assert safe.record_metric(MetricSample(MetricName.OUTCOMES, 1, label))
    assert safe.record_log(LogRecord(LogEvent.REQUEST_FINISHED, LogLevel.INFO, label))
    assert safe.flush(1)


@then("the first failures are classified as sink-error drops")
def cancelled_sink_drops(bdd_state: dict[str, Any]) -> None:
    stats = bdd_state["cancel_stats"]
    assert stats.dropped_metric_sink_error == 1
    assert stats.dropped_log_sink_error == 1


@then("the later observations drain and worker shutdown succeeds")
def cancelled_worker_recovers(bdd_state: dict[str, Any]) -> None:
    assert len(bdd_state["cancel_metrics"].samples) == 1
    assert len(bdd_state["cancel_logs"].records) == 1
    assert bdd_state["cancel_safe"].shutdown(1)


@given("dataclass subclasses attempt to attach credential and prompt fields")
def leaky_observation_types(bdd_state: dict[str, Any]) -> None:
    bdd_state["exact_metrics"] = _Metrics()
    bdd_state["exact_logs"] = _Logs()
    bdd_state["exact_safe"] = SafeObservability(bdd_state["exact_metrics"], bdd_state["exact_logs"])
    bdd_state["leaky_labels"] = _LeakyLabels(
        RuntimeDomain.MCP,
        RuntimeOperation.INVOKE,
        ProviderType.BUILTIN,
        ProtocolVersion.MCP_2026_07_28,
        RuntimeResult.SUCCESS,
        "Bearer raw-token",
        "private document",
    )


@when("those subclasses are submitted as metric or log observations")
def leaky_observations_submitted(bdd_state: dict[str, Any]) -> None:
    safe: SafeObservability = bdd_state["exact_safe"]
    labels = bdd_state["leaky_labels"]
    metric = _LeakyMetric(
        MetricName.REQUESTS,
        1,
        _labels(RuntimeResult.SUCCESS),
        "Bearer raw-token",
        "private document",
    )
    log = _LeakyLog(
        LogEvent.REQUEST_STARTED,
        LogLevel.INFO,
        labels,
        1,
        None,
        "Bearer raw-token",
        "private document",
    )
    with pytest.raises(TypeError):
        safe.record_metric(metric)
    with pytest.raises(TypeError):
        safe.record_metric(MetricSample(MetricName.REQUESTS, 1, labels))
    with pytest.raises(TypeError):
        safe.record_log(log)


@then("every submission is rejected before reaching a sink")
def leaky_observations_rejected(bdd_state: dict[str, Any]) -> None:
    assert bdd_state["exact_metrics"].samples == []
    assert bdd_state["exact_logs"].records == []


@then("no sensitive field appears in the observation payload")
def leaky_payload_absent(bdd_state: dict[str, Any]) -> None:
    safe: SafeObservability = bdd_state["exact_safe"]
    assert safe.flush(1)
    payload = repr((bdd_state["exact_metrics"].samples, bdd_state["exact_logs"].records))
    assert "Bearer" not in payload
    assert "private document" not in payload
    assert safe.shutdown(1)


@given("quota reserve is blocked inside the store")
def blocked_quota_store(bdd_state: dict[str, Any]) -> None:
    key = _key()
    command = QuotaCommand(key, uuid4(), 1, 2, 60, 30)
    reservation = QuotaReservation(
        key,
        command.request_id,
        1,
        QuotaState.RESERVED,
        datetime.now(UTC) + timedelta(seconds=30),
    )
    bdd_state["observer_command"] = command
    bdd_state["observer_store"] = _BlockingObserverStore(reservation)
    bdd_state["observer_accelerator"] = _CountingAccelerator()
    bdd_state["observer_guard"] = QuotaGuard(
        bdd_state["observer_store"], bdd_state["observer_accelerator"]
    )


@when("the guard is closed before the reserve returns")
def close_blocked_guard(bdd_state: dict[str, Any]) -> None:
    async def run() -> None:
        guard: QuotaGuard = bdd_state["observer_guard"]
        store: _BlockingObserverStore = bdd_state["observer_store"]
        command: QuotaCommand = bdd_state["observer_command"]
        reserving = asyncio.create_task(guard.reserve(command))
        await store.started.wait()
        await guard.close()
        store.release_event.set()
        bdd_state["observer_reservation"] = await reserving

    asyncio.run(run())


@then("the in-flight reserve cannot schedule an accelerator observer")
def in_flight_observer_fenced(bdd_state: dict[str, Any]) -> None:
    guard: QuotaGuard = bdd_state["observer_guard"]

    async def flush() -> bool:
        return await guard.flush_observers(0.05)

    assert asyncio.run(flush())
    assert bdd_state["observer_accelerator"].observed == 0
    assert guard.observer_dropped_count == 1


@then("observer flush converges and later reserves fail closed")
def closed_guard_fails_closed(bdd_state: dict[str, Any]) -> None:
    guard: QuotaGuard = bdd_state["observer_guard"]

    async def reserve_after_close() -> None:
        with pytest.raises(RuntimeError):
            await guard.reserve(bdd_state["observer_command"])
        await guard.close()

    asyncio.run(reserve_after_close())


def _read_operations_runbook(bdd_state: dict[str, Any]) -> None:
    path = Path(__file__).resolve().parents[3] / "docs" / "operations" / "runtime-protection.md"
    bdd_state["runbook"] = path.read_text(encoding="utf-8")


def _bash_blocks(runbook: str) -> list[tuple[int, str]]:
    fence = "```"
    return [
        (match.start(), match.group(1))
        for match in re.finditer(rf"{fence}bash\n(.*?){fence}", runbook, flags=re.DOTALL)
    ]


@given("the operations runbook has an executable clean-environment sequence")
def executable_operations_runbook(bdd_state: dict[str, Any]) -> None:
    _read_operations_runbook(bdd_state)


@when("its commands are inspected as a static documentation contract")
def inspect_startup_commands(bdd_state: dict[str, Any]) -> None:
    bdd_state["bash_blocks"] = _bash_blocks(bdd_state["runbook"])


@then("PostgreSQL starts before the first integration command")
def postgres_starts_before_integration(bdd_state: dict[str, Any]) -> None:
    blocks = bdd_state["bash_blocks"]
    postgres_start = next(
        position
        for position, block in blocks
        if "docker run --detach --name ars-f08-postgres" in block
    )
    first_integration = next(
        position
        for position, block in blocks
        if "uv run pytest tests/integration/runtime_protection" in block
    )
    assert postgres_start < first_integration


@then("readiness uses a bounded retry loop that fails with diagnostics")
def readiness_waits_with_bound(bdd_state: dict[str, Any]) -> None:
    readiness = next(
        block
        for _, block in bdd_state["bash_blocks"]
        if "docker run --detach --name ars-f08-postgres" in block
    )
    assert "for attempt in {1..30}; do" in readiness
    assert "pg_isready" in readiness
    assert "sleep 1" in readiness
    assert "docker inspect" in readiness
    assert "docker logs --tail 50" in readiness
    assert "exit 1" in readiness


@given("the operations runbook contains container and host migration commands")
def operations_runbook(bdd_state: dict[str, Any]) -> None:
    _read_operations_runbook(bdd_state)


@when("the migration examples are inspected as static documentation")
def parse_migration_commands(bdd_state: dict[str, Any]) -> None:
    blocks = [block for _, block in _bash_blocks(bdd_state["runbook"])]
    bdd_state["container_migration"] = next(
        block
        for block in blocks
        if "migrations._runner" in block and "docker exec -i ars-f08-postgres psql" in block
    )
    bdd_state["host_migration"] = next(
        block
        for block in blocks
        if "migrations._runner" in block and "-- psql" in block and "docker exec" not in block
    )


@then("container examples target container port 5432")
def container_migration_port(bdd_state: dict[str, Any]) -> None:
    container_command = bdd_state["container_migration"]
    assert "@127.0.0.1:5432/" in container_command
    assert "${ARS_TEST_PORT}" not in container_command
    assert "-- docker exec -i ars-f08-postgres psql" in container_command


@then("host examples use the mapped host port")
def host_migration_port(bdd_state: dict[str, Any]) -> None:
    host_command = bdd_state["host_migration"]
    assert "${ARS_TEST_PORT}" in host_command
    assert "-- psql" in host_command
    assert "docker exec" not in host_command


@then("the runbook states the expected already-applied output")
def migration_noop_output(bdd_state: dict[str, Any]) -> None:
    assert "already applied" in bdd_state["runbook"]
