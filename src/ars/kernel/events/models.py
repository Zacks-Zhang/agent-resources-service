from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from ars.contracts.canonicalization import canonical_bytes

DOMAINS = frozenset({"skill", "mcp", "knowledge", "ontology", "memory", "model"})
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
EVENT_TYPE = re.compile(r"[a-z][a-z0-9_.-]{0,127}")
SCHEMA_VERSION = re.compile(r"[1-9][0-9]*\.[0-9]+\.[0-9]+")
TRACE_ID = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def identifier(value: str, name: str) -> None:
    if IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"{name} is not a safe identifier")


def aware(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def json_object(value: Mapping[str, Any], name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise TypeError(f"{name} must be a JSON object with string keys")
    result = dict(value)
    canonical_bytes(result)
    return result


@dataclass(frozen=True, slots=True)
class Aggregate:
    domain: str
    tenant_id: str
    caller_id: str
    aggregate_id: str

    def __post_init__(self) -> None:
        if self.domain not in DOMAINS:
            raise ValueError("unsupported event domain")
        identifier(self.tenant_id, "tenant_id")
        identifier(self.caller_id, "caller_id")
        identifier(self.aggregate_id, "aggregate_id")


@dataclass(frozen=True, slots=True)
class EventDraft:
    aggregate: Aggregate
    event_id: str
    event_type: str
    occurred_at: datetime
    schema_version: str
    trace_id: str
    payload: Mapping[str, Any]
    business_state: Mapping[str, Any] = field(default_factory=dict)
    payload_hash: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.aggregate, Aggregate):
            raise TypeError("aggregate must be an Aggregate")
        identifier(self.event_id, "event_id")
        if EVENT_TYPE.fullmatch(self.event_type) is None:
            raise ValueError("invalid event_type")
        aware(self.occurred_at, "occurred_at")
        if SCHEMA_VERSION.fullmatch(self.schema_version) is None:
            raise ValueError("invalid schema_version")
        if TRACE_ID.fullmatch(self.trace_id) is None or self.trace_id == "0" * 32:
            raise ValueError("invalid trace_id")
        object.__setattr__(self, "payload", json_object(self.payload, "payload"))
        object.__setattr__(
            self, "business_state", json_object(self.business_state, "business_state")
        )
        calculated = digest(self.payload)
        if self.payload_hash is not None and self.payload_hash != calculated:
            raise ValueError("payload_hash does not match payload")
        object.__setattr__(self, "payload_hash", calculated)


@dataclass(frozen=True, slots=True)
class StoredEvent:
    aggregate: Aggregate
    aggregate_seq: int
    event_id: str
    event_type: str
    occurred_at: datetime
    schema_version: str
    trace_id: str
    payload: Mapping[str, Any]
    payload_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.aggregate, Aggregate):
            raise TypeError("aggregate must be an Aggregate")
        if isinstance(self.aggregate_seq, bool) or self.aggregate_seq < 1:
            raise ValueError("aggregate_seq must be positive")
        identifier(self.event_id, "event_id")
        if EVENT_TYPE.fullmatch(self.event_type) is None:
            raise ValueError("invalid event_type")
        aware(self.occurred_at, "occurred_at")
        if SCHEMA_VERSION.fullmatch(self.schema_version) is None:
            raise ValueError("invalid schema_version")
        if TRACE_ID.fullmatch(self.trace_id) is None or self.trace_id == "0" * 32:
            raise ValueError("invalid trace_id")
        object.__setattr__(self, "payload", json_object(self.payload, "payload"))
        if DIGEST.fullmatch(self.payload_hash) is None or self.payload_hash != digest(self.payload):
            raise ValueError("payload_hash does not match payload")


@dataclass(frozen=True, slots=True)
class Publication:
    event: StoredEvent
    owner: str
    epoch: int
    expires_at: datetime

    def __post_init__(self) -> None:
        identifier(self.owner, "owner")
        if isinstance(self.epoch, bool) or self.epoch < 1:
            raise ValueError("publication epoch must be positive")
        aware(self.expires_at, "expires_at")


class DeliveryStatus(StrEnum):
    APPLIED = "applied"
    DUPLICATE = "duplicate"
    GAP = "gap"
    INTEGRITY_CONFLICT = "integrity_conflict"


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    status: DeliveryStatus
    last_applied_seq: int
