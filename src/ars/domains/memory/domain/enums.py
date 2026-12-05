"""手工记忆域枚举。"""

from __future__ import annotations

from enum import StrEnum


class ItemKind(StrEnum):
    SEMANTIC = "semantic"
    EPISODIC = "episodic"
    PREFERENCE = "preference"
    PROCEDURAL = "procedural"


class Sensitivity(StrEnum):
    NORMAL = "normal"
    SENSITIVE = "sensitive"


class ItemStatus(StrEnum):
    ACTIVE = "active"
    INVALIDATED = "invalidated"
    FORGOTTEN = "forgotten"


class SpaceStatus(StrEnum):
    ACTIVE = "active"
    FORGOTTEN = "forgotten"


class RevisionState(StrEnum):
    CURRENT = "current"
    SUPERSEDED = "superseded"
    COMPETING = "competing"


class Resolution(StrEnum):
    ACCEPTED = "accepted"
    PENDING = "pending"
    REJECTED = "rejected"


class ChangeType(StrEnum):
    CREATE = "create"
    UPDATE = "update"
    INVALIDATE = "invalidate"
    FORGET = "forget"
    CONFLICT = "conflict"
    RESOLVE = "resolve"


class ActorKind(StrEnum):
    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"
    CALLER = "caller"


class ProvenanceKind(StrEnum):
    EPISODE = "episode"
    DOCUMENT = "document"
    EXTERNAL = "external"


class TaskKind(StrEnum):
    FORGET = "forget"
    EXPORT = "export"


class TaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ExternalCleanup(StrEnum):
    PENDING_RECONCILIATION = "pending_reconciliation"
    NOT_REQUIRED = "not_required"
    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"
