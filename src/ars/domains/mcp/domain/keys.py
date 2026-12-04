"""版本化信任事实：签名 key、撤销事件与状态机。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from ._validation import (
    ensure_aware,
    ensure_identifier,
    ensure_json_object,
    ensure_nonempty,
    ensure_positive,
)
from .errors import SigningKeyTransitionInvalid


class KeyState(StrEnum):
    ACTIVE = "ACTIVE"
    RETIRING = "RETIRING"
    REVOKED = "REVOKED"


_ALLOWED_TRANSITIONS = frozenset(
    {
        (KeyState.ACTIVE, KeyState.ACTIVE),
        (KeyState.ACTIVE, KeyState.RETIRING),
        (KeyState.ACTIVE, KeyState.REVOKED),
        (KeyState.RETIRING, KeyState.RETIRING),
        (KeyState.RETIRING, KeyState.REVOKED),
    }
)


@dataclass(frozen=True, slots=True)
class SigningKey:
    """追加写的信任事实：同一 key_id 的 key_revision 严格单调。"""

    key_id: str
    key_revision: int
    public_key_jwk: Mapping[str, object]
    state: KeyState
    not_before: datetime
    not_after: datetime
    retire_at: datetime | None = None
    revocation_id: str | None = None
    revocation_reason: str | None = None
    evidence_ref: str | None = None
    supersedes_revision: int | None = None

    def __post_init__(self) -> None:
        ensure_identifier(self.key_id, "key_id")
        ensure_positive(self.key_revision, "key_revision")
        jwk = ensure_json_object(self.public_key_jwk, "public_key_jwk")
        if (
            set(jwk) != {"crv", "kty", "x"}
            or jwk["kty"] != "OKP"
            or jwk["crv"] != "Ed25519"
            or not isinstance(jwk["x"], str)
        ):
            raise ValueError("public_key_jwk must be an Ed25519 public JWK")
        object.__setattr__(self, "public_key_jwk", jwk)
        ensure_aware(self.not_before, "not_before")
        ensure_aware(self.not_after, "not_after")
        if self.not_before >= self.not_after:
            raise ValueError("not_before must be earlier than not_after")
        if self.retire_at is not None:
            ensure_aware(self.retire_at, "retire_at")
        if self.supersedes_revision is not None:
            ensure_positive(self.supersedes_revision, "supersedes_revision")
        if self.state is KeyState.REVOKED:
            if self.revocation_id is None or self.revocation_reason is None:
                raise ValueError("revoked key requires revocation_id and revocation_reason")
        elif self.revocation_id is not None or self.revocation_reason is not None:
            raise ValueError("only revoked keys carry revocation fields")


def _within_window(
    now: datetime, not_before: datetime, not_after: datetime, retire_at: datetime | None
) -> bool:
    if now < not_before or now > not_after:
        return False
    return retire_at is None or now <= retire_at


def can_sign(
    *,
    state: KeyState,
    now: datetime,
    not_before: datetime,
    not_after: datetime,
    retire_at: datetime | None,
) -> bool:
    """只有 ACTIVE 且处于有效期的 key 可以签新 snapshot。"""

    return state is KeyState.ACTIVE and _within_window(now, not_before, not_after, retire_at)


def can_verify(
    *,
    state: KeyState,
    now: datetime,
    not_before: datetime,
    not_after: datetime,
    retire_at: datetime | None,
) -> bool:
    """ACTIVE 与 RETIRING 可在有效期内验签；REVOKED 永远不可用。"""

    if state not in (KeyState.ACTIVE, KeyState.RETIRING):
        return False
    return _within_window(now, not_before, not_after, retire_at)


def assert_transition(previous: SigningKey | None, current: SigningKey) -> None:
    """校验追加写的 key 版本：revision 严格 +1，REVOKED 是不可逆终态。"""

    if previous is None:
        if current.key_revision != 1 or current.supersedes_revision is not None:
            raise SigningKeyTransitionInvalid(
                "first key revision must be 1 without supersedes_revision"
            )
        return
    if previous.key_id != current.key_id:
        raise SigningKeyTransitionInvalid("key revisions must keep the same key_id")
    if current.key_revision != previous.key_revision + 1:
        raise SigningKeyTransitionInvalid("key_revision must increase by exactly one")
    if current.supersedes_revision != previous.key_revision:
        raise SigningKeyTransitionInvalid(
            "supersedes_revision must reference the previous revision"
        )
    if (previous.state, current.state) not in _ALLOWED_TRANSITIONS:
        raise SigningKeyTransitionInvalid(
            f"illegal key state transition: {previous.state} -> {current.state}"
        )


@dataclass(frozen=True, slots=True)
class KeyEvent:
    """与 key 状态写入同事务提交的不可变 outbox 事件。"""

    event_id: str
    key_id: str
    key_revision: int
    state: KeyState
    effective_at: datetime
    revocation_id: str | None
    reason: str
    evidence_ref: str

    def __post_init__(self) -> None:
        ensure_nonempty(self.event_id, "event_id")
        ensure_identifier(self.key_id, "key_id")
        ensure_positive(self.key_revision, "key_revision")
        ensure_aware(self.effective_at, "effective_at")
        ensure_nonempty(self.reason, "reason")
        ensure_nonempty(self.evidence_ref, "evidence_ref")
        if self.state is KeyState.REVOKED:
            if self.revocation_id is None:
                raise ValueError("revoked key event requires revocation_id")
        elif self.revocation_id is not None:
            raise ValueError("only revoked key events carry revocation_id")
