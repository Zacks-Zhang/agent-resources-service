from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

DOMAINS = frozenset({"skill", "mcp", "knowledge", "ontology", "memory", "model"})
OUTCOMES = frozenset({"allowed", "denied", "succeeded", "failed", "outcome_unknown"})
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
SAFE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,2047}")
ACTION = re.compile(r"[a-z][a-z0-9_.:-]{0,127}")
REASON = re.compile(r"[a-z][a-z0-9_.-]{0,127}")
TRACE_ID = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _match(pattern: re.Pattern[str], value: str, name: str) -> None:
    if pattern.fullmatch(value) is None:
        raise ValueError(f"invalid {name}")


def _optional_ref(value: str | None, name: str) -> None:
    if value is not None:
        _match(SAFE_REF, value, name)


def _revision(value: int | None, name: str, *, positive: bool = False) -> None:
    if value is not None and (isinstance(value, bool) or value < (1 if positive else 0)):
        raise ValueError(f"invalid {name}")


@dataclass(frozen=True, slots=True)
class AuditRecord:
    audit_id: str
    occurred_at: datetime
    tenant_id: str
    caller_id: str
    principal_id: str
    domain: str
    action: str
    outcome: str
    request_id: str
    trace_id: str
    request_hash: str
    resource_ref: str
    reason_code: str
    evidence_hash: str
    actor_ref: str | None = None
    user_ref: str | None = None
    client_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    task_id: str | None = None
    task_revision: int | None = None
    fencing_epoch: int | None = None
    event_id: str | None = None
    event_domain: str | None = None
    event_aggregate_id: str | None = None
    event_aggregate_seq: int | None = None
    provider_revision: int | None = None
    plugin_revision: int | None = None
    manifest_revision: int | None = None
    policy_revision: int | None = None
    source_revision: int | None = None

    def __post_init__(self) -> None:
        for name in ("audit_id", "tenant_id", "caller_id", "principal_id", "request_id"):
            _match(IDENTIFIER, getattr(self, name), name)
        if self.occurred_at.tzinfo is None or self.occurred_at.utcoffset() is None:
            raise ValueError("occurred_at must be timezone-aware")
        if self.domain not in DOMAINS or self.outcome not in OUTCOMES:
            raise ValueError("unsupported audit domain or outcome")
        _match(ACTION, self.action, "action")
        _match(REASON, self.reason_code, "reason_code")
        _match(SAFE_REF, self.resource_ref, "resource_ref")
        for name in ("request_hash", "evidence_hash"):
            _match(DIGEST, getattr(self, name), name)
        if TRACE_ID.fullmatch(self.trace_id) is None or self.trace_id == "0" * 32:
            raise ValueError("invalid trace_id")
        self._validate_optional_refs()
        self._validate_task_link()
        self._validate_event_link()
        self._validate_revisions()

    def _validate_optional_refs(self) -> None:
        for name in ("actor_ref", "user_ref", "client_id", "agent_id", "session_id"):
            _optional_ref(getattr(self, name), name)

    def _validate_task_link(self) -> None:
        values = (self.task_id, self.task_revision, self.fencing_epoch)
        if any(value is not None for value in values) and not all(
            value is not None for value in values
        ):
            raise ValueError("task correlation requires id, revision, and fencing epoch")
        if self.task_id is not None:
            _match(IDENTIFIER, self.task_id, "task_id")
            _revision(self.task_revision, "task_revision", positive=True)
            _revision(self.fencing_epoch, "fencing_epoch")

    def _validate_event_link(self) -> None:
        values = (
            self.event_id,
            self.event_domain,
            self.event_aggregate_id,
            self.event_aggregate_seq,
        )
        if any(value is not None for value in values) and not all(
            value is not None for value in values
        ):
            raise ValueError("event correlation requires its complete identity")
        if self.event_id is not None:
            _match(IDENTIFIER, self.event_id, "event_id")
            _match(IDENTIFIER, self.event_aggregate_id or "", "event_aggregate_id")
            _revision(self.event_aggregate_seq, "event_aggregate_seq", positive=True)
            if self.event_domain not in DOMAINS:
                raise ValueError("invalid event_domain")

    def _validate_revisions(self) -> None:
        for name in (
            "provider_revision",
            "plugin_revision",
            "manifest_revision",
            "policy_revision",
            "source_revision",
        ):
            _revision(getattr(self, name), name)
