"""四维限流：caller、alias、provider account、model 各自按窗口计数，复用 F08 QuotaGuard。

QuotaStore 为进程内实现，语义对齐 kernel_quota.reserve_quota/settle_quota：固定窗口、
过期保留量转为 outcome_unknown 且仍计入窗口、同 request_id 重入返回原保留量。
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID, uuid4

from ars.domains.model.domain.errors import RateLimited
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import AdmissionRequest
from ars.kernel.quota import (
    PartitionKey,
    QuotaCommand,
    QuotaConflictError,
    QuotaExceededError,
    QuotaGuard,
    QuotaOutcome,
    QuotaReservation,
    QuotaState,
)

_LEASE_SECONDS = 60
_COUNTED = frozenset({QuotaState.RESERVED, QuotaState.COMMITTED, QuotaState.OUTCOME_UNKNOWN})


class RateLimitDimension(StrEnum):
    CALLER = "caller"
    ALIAS = "alias"
    PROVIDER_ACCOUNT = "provider_account"
    MODEL = "model"


@dataclass(frozen=True, slots=True, kw_only=True)
class RateLimitRule:
    limit: int
    window_seconds: int

    def __post_init__(self) -> None:
        for name in ("limit", "window_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")


@dataclass
class _Entry:
    command: QuotaCommand
    state: QuotaState
    outcome: QuotaOutcome | None
    reserved_at: datetime
    expires_at: datetime


class InMemoryQuotaStore:
    """进程内 QuotaStore：按 (partition, request_id) 保存保留量并按固定窗口求和。"""

    def __init__(self, *, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._entries: dict[UUID, _Entry] = {}

    async def reserve(self, command: QuotaCommand) -> QuotaReservation | None:
        now = self._clock()
        self._recover_expired(now)
        self._prune_closed_windows(now)
        existing = self._entries.get(command.request_id)
        if existing is not None:
            return self._reenter(existing, command)
        window_start = _window_start(now, command.window_seconds)
        self._ensure_window_shape(command, window_start)
        used = sum(
            entry.command.units
            for entry in self._entries.values()
            if entry.command.partition == command.partition
            and _window_start(entry.reserved_at, entry.command.window_seconds) == window_start
            and entry.command.window_seconds == command.window_seconds
            and entry.state in _COUNTED
        )
        if used > command.limit - command.units:
            return None
        self._entries[command.request_id] = _Entry(
            command=command,
            state=QuotaState.RESERVED,
            outcome=None,
            reserved_at=now,
            expires_at=now + timedelta(seconds=command.lease_seconds),
        )
        return _reservation(
            command, QuotaState.RESERVED, now + timedelta(seconds=command.lease_seconds)
        )

    async def settle(
        self, reservation: QuotaReservation, outcome: QuotaOutcome
    ) -> QuotaReservation:
        entry = self._entry(reservation)
        now = self._clock()
        self._recover_expired(now)
        if entry.state is QuotaState.OUTCOME_UNKNOWN:
            return _stored(entry)
        if entry.state is QuotaState.COMMITTED:
            if entry.outcome is not outcome:
                raise QuotaConflictError
            return _stored(entry)
        if entry.state is not QuotaState.RESERVED:
            raise QuotaConflictError
        entry.state = QuotaState.COMMITTED
        entry.outcome = outcome
        return _stored(entry)

    async def release(self, reservation: QuotaReservation) -> QuotaReservation:
        entry = self._entry(reservation)
        if entry.state is not QuotaState.RESERVED:
            raise QuotaConflictError
        entry.state = QuotaState.RELEASED
        return _stored(entry)

    def _recover_expired(self, now: datetime) -> None:
        for entry in self._entries.values():
            if entry.state is QuotaState.RESERVED and entry.expires_at <= now:
                entry.state = QuotaState.OUTCOME_UNKNOWN
                entry.outcome = QuotaOutcome.OUTCOME_UNKNOWN

    def _prune_closed_windows(self, now: datetime) -> None:
        """只保留仍可能落入当前窗口的条目，进程内计数不会随请求量无限增长。"""

        closed = [
            request_id
            for request_id, entry in self._entries.items()
            if entry.reserved_at + timedelta(seconds=entry.command.window_seconds) <= now
        ]
        for request_id in closed:
            del self._entries[request_id]

    def _reenter(self, entry: _Entry, command: QuotaCommand) -> QuotaReservation:
        stored = entry.command
        if (
            stored.partition.domain != command.partition.domain
            or stored.units != command.units
            or stored.window_seconds != command.window_seconds
        ):
            raise QuotaConflictError
        if entry.state is not QuotaState.RESERVED:
            raise QuotaConflictError
        return _stored(entry)

    def _ensure_window_shape(self, command: QuotaCommand, window_start: datetime) -> None:
        window_end = window_start + timedelta(seconds=command.window_seconds)
        for entry in self._entries.values():
            if entry.command.partition != command.partition:
                continue
            start = _window_start(entry.reserved_at, entry.command.window_seconds)
            other_end = start + timedelta(seconds=entry.command.window_seconds)
            overlaps = start < window_end and other_end > window_start
            if entry.command.window_seconds != command.window_seconds and overlaps:
                raise QuotaConflictError

    def _entry(self, reservation: QuotaReservation) -> _Entry:
        entry = self._entries.get(reservation.request_id)
        if entry is None:
            raise QuotaConflictError
        return entry


def _window_start(moment: datetime, window_seconds: int) -> datetime:
    epoch = math.floor(moment.timestamp() / window_seconds) * window_seconds
    return datetime.fromtimestamp(epoch, tz=moment.tzinfo)


def _reservation(
    command: QuotaCommand, state: QuotaState, expires_at: datetime
) -> QuotaReservation:
    return QuotaReservation(command.partition, command.request_id, command.units, state, expires_at)


def _stored(entry: _Entry) -> QuotaReservation:
    return QuotaReservation(
        entry.command.partition,
        entry.command.request_id,
        entry.command.units,
        entry.state,
        entry.expires_at,
        entry.outcome,
    )


class RateLimiter:
    """每个维度各自一个 QuotaGuard 桶；任一维度超限抛 RateLimited 且不消耗其他维度。

    先在全部维度预留，再统一结算为已消费；中途被拒则释放已预留的维度，Retry-After 为窗口长度。
    """

    def __init__(
        self, rules: Mapping[RateLimitDimension, RateLimitRule], *, clock: Callable[[], datetime]
    ) -> None:
        self._rules = dict(rules)
        self._clock = clock
        self._guards: dict[tuple[str, str], QuotaGuard] = {}

    async def admit(self, request: AdmissionRequest) -> None:
        reserved: list[tuple[QuotaGuard, QuotaReservation]] = []
        for dimension, rule in self._rules.items():
            guard = self._guard(dimension, _dimension_value(dimension, request), request.scope)
            command = QuotaCommand(
                PartitionKey(request.scope.tenant_id, request.scope.caller_id, "model"),
                uuid4(),
                units=1,
                limit=rule.limit,
                window_seconds=rule.window_seconds,
                lease_seconds=_LEASE_SECONDS,
            )
            try:
                reservation = await guard.reserve(command)
            except QuotaExceededError as error:
                for held_guard, held in reserved:
                    await held_guard.release(held)
                raise RateLimited(retry_after_ms=error.retry_after_seconds * 1000) from None
            reserved.append((guard, reservation))
        for held_guard, held in reserved:
            await held_guard.settle(held, QuotaOutcome.SUCCEEDED)

    def _guard(self, dimension: RateLimitDimension, value: str, scope: CallerScope) -> QuotaGuard:
        key = (dimension.value, f"{scope.tenant_id}:{scope.caller_id}:{value}")
        guard = self._guards.get(key)
        if guard is None:
            guard = QuotaGuard(InMemoryQuotaStore(clock=self._clock))
            self._guards[key] = guard
        return guard


def _dimension_value(dimension: RateLimitDimension, request: AdmissionRequest) -> str:
    if dimension is RateLimitDimension.ALIAS:
        return request.alias
    if dimension is RateLimitDimension.PROVIDER_ACCOUNT:
        return request.provider_account
    if dimension is RateLimitDimension.MODEL:
        return request.model_id
    return ""
