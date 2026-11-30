from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from threading import RLock
from typing import Any, Protocol, cast

from .contracts import (
    TrustContractError,
    digest_value,
    validate_event,
    validate_revocation,
    validate_view,
)
from .models import (
    AcceptedTrustView,
    DecisionCacheKey,
    EventResult,
    EventStatus,
    TrustDecision,
    TrustScope,
)

MAX_VIEW_AGE = timedelta(seconds=60)


class TrustUnavailable(Exception):
    """A trust decision cannot be made from the supplied local evidence."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"trust unavailable: {reason}")


class SignatureVerifier(Protocol):
    def verify_registry_view(self, payload: dict[str, Any], signature: str) -> bool: ...

    def verify_policy(
        self,
        policy: dict[str, Any],
        signer_anchor_id: str,
        signature: str,
    ) -> bool: ...


class RegistrySigner(Protocol):
    def sign_view(self, payload: dict[str, Any]) -> str: ...


def visible_anchor_ids_are_unique(anchors: Sequence[Mapping[str, Any]]) -> bool:
    anchor_ids = [cast(str, item["anchor_id"]) for item in anchors]
    return len(anchor_ids) == len(set(anchor_ids))


@dataclass(frozen=True, slots=True)
class RevocationIndex:
    view_revision: int
    revocations: tuple[dict[str, Any], ...]
    ref: str
    digest: str
    payload: dict[str, Any]

    @classmethod
    def build(
        cls,
        revocations: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        view_revision: int,
    ) -> RevocationIndex:
        if isinstance(view_revision, bool) or view_revision < 1:
            raise ValueError("view_revision must be positive")
        validated = [validate_revocation(item) for item in revocations]
        ordered = tuple(
            sorted(
                validated,
                key=lambda item: (
                    item["scope_type"],
                    item["scope_id"],
                    item["subject_type"],
                    item["subject_id"],
                    item["revocation_id"],
                ),
            )
        )
        payload = {
            "schema_version": 1,
            "view_revision": view_revision,
            "revocations": list(ordered),
        }
        return cls(
            view_revision=view_revision,
            revocations=ordered,
            ref=f"plugin-trust:revocation-index:{view_revision}",
            digest=digest_value(payload),
            payload=payload,
        )

    def verify(
        self, revocations: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None
    ) -> None:
        supplied = self.revocations if revocations is None else tuple(revocations)
        rebuilt = type(self).build(list(supplied), self.view_revision)
        if rebuilt.ref != self.ref or rebuilt.digest != self.digest:
            raise TrustUnavailable("revocation index digest mismatch")


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise TrustUnavailable("timestamp invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise TrustUnavailable("timestamp invalid") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise TrustUnavailable("timestamp invalid")
    return parsed


class TrustViewGuard:
    def __init__(self, verifier: SignatureVerifier) -> None:
        self._verifier = verifier
        self._local_revision = 0

    def accept(
        self,
        view: dict[str, Any],
        index: RevocationIndex,
        local_revision: int,
        now: datetime,
    ) -> AcceptedTrustView:
        try:
            validated = validate_view(view)
        except TrustContractError:
            raise TrustUnavailable("view contract") from None
        if not visible_anchor_ids_are_unique(validated["anchor_states"]):
            raise TrustUnavailable("visible anchor identity is ambiguous")
        revision = cast(int, validated["view_revision"])
        floor = max(local_revision, self._local_revision)
        if revision < floor:
            raise TrustUnavailable("view_revision cannot roll back")
        if index.view_revision != revision:
            raise TrustUnavailable("revocation index revision mismatch")
        index.verify()
        if (
            validated["revocation_index_ref"] != index.ref
            or validated["revocation_index_digest"] != index.digest
        ):
            raise TrustUnavailable("revocation index digest mismatch")
        issued = _timestamp(validated["issued_at"])
        expires = _timestamp(validated["expires_at"])
        if issued > now or now - issued > MAX_VIEW_AGE:
            raise TrustUnavailable("view stale")
        if expires <= now:
            raise TrustUnavailable("view expired")
        unsigned = dict(validated)
        signature = cast(str, unsigned.pop("registry_signature"))
        try:
            valid = self._verifier.verify_registry_view(unsigned, signature)
        except Exception:
            valid = False
        if not valid:
            raise TrustUnavailable("view signature invalid")
        self._local_revision = revision
        return AcceptedTrustView(revision, index.revocations, dict(validated))


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    decision: TrustDecision
    view_fence: tuple[int, str]
    revocation_watermark: tuple[tuple[str, str, int], ...]
    valid_until: datetime


class TrustDecisionCache:
    def __init__(self, max_entries: int = 4096) -> None:
        if isinstance(max_entries, bool) or max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._entries: OrderedDict[DecisionCacheKey, _CacheEntry] = OrderedDict()
        self._max_entries = max_entries
        self._lock = RLock()

    def put(
        self,
        key: DecisionCacheKey,
        decision: TrustDecision,
        *,
        view_fence: tuple[int, str],
        revocation_watermark: tuple[tuple[str, str, int], ...],
        valid_until: datetime,
    ) -> None:
        with self._lock:
            self._entries[key] = _CacheEntry(
                decision,
                view_fence,
                tuple(sorted(revocation_watermark)),
                valid_until,
            )
            self._entries.move_to_end(key)
            if len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def get(
        self,
        key: DecisionCacheKey,
        *,
        view_fence: tuple[int, str],
        revocation_watermark: tuple[tuple[str, str, int], ...],
        now: datetime,
    ) -> TrustDecision | None:
        with self._lock:
            entry = self._entries.get(key)
            if (
                entry is None
                or entry.view_fence != view_fence
                or entry.revocation_watermark != tuple(sorted(revocation_watermark))
                or now >= entry.valid_until
            ):
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return entry.decision

    def invalidate_scope(self, scope: TrustScope) -> None:
        del scope
        with self._lock:
            self._entries.clear()


@dataclass(slots=True)
class _ConsumerScope:
    last_applied: int = 0
    events: dict[int, tuple[str, str]] = field(default_factory=dict)
    event_ids: dict[str, int] = field(default_factory=dict)
    gaps: set[int] = field(default_factory=set)


class TrustEventConsumer:
    def __init__(self) -> None:
        self._scopes: dict[tuple[str, str, str], _ConsumerScope] = {}
        self._trust_view_revision = 0

    @property
    def trust_view_revision(self) -> int:
        return self._trust_view_revision

    @property
    def last_applied(self) -> int:
        return max((state.last_applied for state in self._scopes.values()), default=0)

    @property
    def pending_gap(self) -> int | None:
        values = [min(state.gaps) for state in self._scopes.values() if state.gaps]
        return min(values) if values else None

    def observe_view(self, revision: int) -> None:
        if isinstance(revision, bool) or revision < 1:
            raise TrustUnavailable("view_revision invalid")
        if revision <= self._trust_view_revision:
            raise TrustUnavailable("view_revision did not advance")
        self._trust_view_revision = revision

    def apply(self, event: dict[str, Any], *, owner_tenant_id: str) -> EventResult:
        if not owner_tenant_id:
            return EventResult(EventStatus.INVALID, reason="tenant context invalid")
        try:
            validated = validate_event(event)
        except TrustContractError:
            return EventResult(EventStatus.INVALID, reason="event contract rejected")
        scope = TrustScope(cast(str, validated["scope_type"]), cast(str, validated["scope_id"]))
        if not scope.canonical_for_owner(owner_tenant_id):
            return EventResult(EventStatus.INVALID, reason="scope identity invalid")
        self._trust_view_revision = max(
            self._trust_view_revision, cast(int, validated["trust_view_revision"])
        )
        key = (
            owner_tenant_id,
            scope.scope_type.value,
            scope.scope_id,
        )
        state = self._scopes.setdefault(key, _ConsumerScope())
        classified = self._classify(state, validated)
        if classified is not None:
            return classified
        sequence = cast(int, validated["trust_seq"])
        expected = state.last_applied + 1
        if sequence > expected:
            state.gaps.add(sequence)
            return EventResult(EventStatus.GAP, expected, "trust sequence gap")
        state.events[sequence] = (cast(str, validated["event_id"]), digest_value(validated))
        state.event_ids[cast(str, validated["event_id"])] = sequence
        state.last_applied = sequence
        state.gaps.discard(sequence)
        return EventResult(EventStatus.APPLIED, sequence)

    @staticmethod
    def _classify(state: _ConsumerScope, event: dict[str, Any]) -> EventResult | None:
        sequence = cast(int, event["trust_seq"])
        event_id = cast(str, event["event_id"])
        payload_hash = digest_value(event)
        known = state.events.get(sequence)
        if known is not None and known == (event_id, payload_hash):
            return EventResult(EventStatus.DUPLICATE, state.last_applied)
        if known is not None or event_id in state.event_ids:
            return EventResult(
                EventStatus.INTEGRITY_CONFLICT,
                state.last_applied,
                "event identity conflict",
            )
        if sequence <= state.last_applied:
            return EventResult(EventStatus.STALE, state.last_applied, "old event")
        return None
