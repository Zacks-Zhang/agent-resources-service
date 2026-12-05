"""知识库域枚举（D03 文本纵切）。"""

from __future__ import annotations

from enum import StrEnum


class MimeKind(StrEnum):
    TEXT_PLAIN = "text/plain"
    TEXT_MARKDOWN = "text/markdown"


class SourceKind(StrEnum):
    TEXT = "text"
    UPLOAD = "upload"


class KnowledgeBaseStatus(StrEnum):
    ACTIVE = "active"
    DELETED = "deleted"


class DocumentStatus(StrEnum):
    ACTIVE = "active"
    DELETED = "deleted"


class ParseStatus(StrEnum):
    PENDING = "pending"
    PARSED = "parsed"
    FAILED = "failed"


class IndexRevisionStatus(StrEnum):
    BUILDING = "building"
    PUBLISHED = "published"
    SUPERSEDED = "superseded"


class UploadStatus(StrEnum):
    OPEN = "open"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class TaskKind(StrEnum):
    INGEST = "ingest"
    CLEANUP = "cleanup"


class TaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class StageName(StrEnum):
    PARSE = "parse"
    CHUNK = "chunk"
    INDEX = "index"
    PUBLISH = "publish"


class StageStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class CleanupStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    CONFIRMED = "confirmed"
    RECONCILE_REQUIRED = "reconcile_required"


class RetrievalMode(StrEnum):
    FULLTEXT = "fulltext"


class ScoreKind(StrEnum):
    TS_RANK_CD = "ts_rank_cd"
