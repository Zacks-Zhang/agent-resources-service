"""上传会话：服务端生成对象 key，短期单用途预签名 URL，完成时校验声明。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from ._validation import (
    ensure_aware,
    ensure_digest,
    ensure_nonempty,
    ensure_positive,
    ensure_text,
    require_instance,
)
from .enums import MimeKind, UploadStatus
from .scope import CallerScope


@dataclass(frozen=True, slots=True)
class UploadSession:
    caller: CallerScope
    kb_id: UUID
    document_id: UUID
    version_id: UUID
    upload_session_id: UUID
    title: str
    mime_type: MimeKind
    declared_byte_size: int
    declared_digest: str
    object_key: str
    status: UploadStatus
    expires_at: datetime
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        for value, name in (
            (self.kb_id, "kb_id"),
            (self.document_id, "document_id"),
            (self.version_id, "version_id"),
            (self.upload_session_id, "upload_session_id"),
        ):
            require_instance(value, UUID, name)
        ensure_text(self.title, "title", limit=1024)
        require_instance(self.mime_type, MimeKind, "mime_type")
        ensure_positive(self.declared_byte_size, "declared_byte_size")
        ensure_digest(self.declared_digest, "declared_digest")
        ensure_nonempty(self.object_key, "object_key")
        require_instance(self.status, UploadStatus, "status")
        ensure_aware(self.expires_at, "expires_at")
        ensure_aware(self.created_at, "created_at")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
