"""进程内信任 epoch：缓存与 cursor 必须绑定 (key_id, key_revision, state)。"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from dataclasses import dataclass

from ars.domains.mcp.domain._validation import ensure_identifier, ensure_positive
from ars.domains.mcp.domain.errors import (
    CapabilityViewChanged,
    SigningKeyTransitionInvalid,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.keys import KeyState


@dataclass(frozen=True, slots=True)
class TrustEpoch:
    """不可变信任代际；revision 与 state 共同决定派生缓存是否仍可读。"""

    key_id: str
    key_revision: int
    state: KeyState

    def __post_init__(self) -> None:
        ensure_identifier(self.key_id, "key_id")
        ensure_positive(self.key_revision, "key_revision")
        if not isinstance(self.state, KeyState):
            raise TypeError("state must be a KeyState")

    @property
    def token(self) -> str:
        return f"{self.key_id}:{self.key_revision}:{self.state.value}"


class TrustEpochRegistry:
    """单临界区切换 epoch；拒绝迟到事件与任何 REVOKED 复活。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._epochs: dict[str, TrustEpoch] = {}

    def observe(self, key_id: str, key_revision: int, state: KeyState) -> TrustEpoch:
        observed = TrustEpoch(key_id=key_id, key_revision=key_revision, state=state)
        with self._lock:
            current = self._epochs.get(key_id)
            if current is None:
                self._epochs[key_id] = observed
                return observed
            if current.state is KeyState.REVOKED:
                return current
            if observed.key_revision < current.key_revision:
                return current
            if observed.key_revision == current.key_revision:
                if observed.state is not current.state:
                    raise SigningKeyTransitionInvalid(
                        "the same key revision cannot carry two states"
                    )
                return current
            self._epochs[key_id] = observed
            return observed

    def current(self, key_id: str) -> TrustEpoch | None:
        with self._lock:
            return self._epochs.get(key_id)

    def epoch_token(self, key_id: str) -> str | None:
        epoch = self.current(key_id)
        return None if epoch is None else epoch.token


class KeyBoundCache:
    """派生缓存：旧 epoch 的命中在读取前被拒绝，物理清理不是正确性前提。"""

    def __init__(self, *, registry: TrustEpochRegistry) -> None:
        self._registry = registry
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], object] = {}

    def get(self, epoch: TrustEpoch, key: str) -> object | None:
        if self._registry.current(epoch.key_id) != epoch:
            return None
        with self._lock:
            return self._entries.get((epoch.token, key))

    def put(self, epoch: TrustEpoch, key: str, value: object) -> None:
        if self._registry.current(epoch.key_id) != epoch:
            raise CapabilityViewChanged("trust epoch changed before the cache write")
        with self._lock:
            self._entries[(epoch.token, key)] = value


@dataclass(frozen=True, slots=True)
class CursorBinding:
    """cursor 载荷中必须显式携带的信任绑定。"""

    key_id: str
    key_revision: int
    state: KeyState

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> CursorBinding:
        key_id = payload.get("key_id")
        revision = payload.get("key_revision")
        state = payload.get("state")
        if (
            not isinstance(key_id, str)
            or isinstance(revision, bool)
            or not isinstance(revision, int)
            or not isinstance(state, str)
        ):
            raise CapabilityViewChanged("cursor does not carry a valid trust binding")
        try:
            parsed = KeyState(state)
        except ValueError as error:
            raise CapabilityViewChanged("cursor carries an unknown key state") from error
        return cls(key_id=key_id, key_revision=revision, state=parsed)

    def __post_init__(self) -> None:
        ensure_identifier(self.key_id, "key_id")
        ensure_positive(self.key_revision, "key_revision")
        if not isinstance(self.state, KeyState):
            raise TypeError("state must be a KeyState")


class CursorValidator:
    """cursor 校验 fail-closed：无法确认 key 状态时拒绝继续分页。"""

    def __init__(self, *, registry: TrustEpochRegistry) -> None:
        self._registry = registry

    def validate(self, payload: Mapping[str, object]) -> TrustEpoch:
        binding = CursorBinding.from_payload(payload)
        epoch = self._registry.current(binding.key_id)
        if epoch is None:
            raise SigningKeyUnusable("cannot confirm the signing key state for this cursor")
        if epoch.key_revision != binding.key_revision or epoch.state is not binding.state:
            raise CapabilityViewChanged("cursor was issued for another trust epoch")
        return epoch
