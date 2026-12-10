"""上传会话：短期单用途预签名 PUT、完成时校验大小/digest/mime 与会话状态后创建文档。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from ars.domains.knowledge.application.access import KNOWLEDGE_SCOPE, require_scopes
from ars.domains.knowledge.application.documents import knowledge_object_key, sha256_digest
from ars.domains.knowledge.application.kb_commands import (
    active_base_for_update,
    idempotent_command,
)
from ars.domains.knowledge.application.unit_of_work import (
    CommandResult,
    KnowledgeUnitOfWork,
    open_idempotency,
    peek_idempotency,
)
from ars.domains.knowledge.application.views import document_view, upload_session_view
from ars.domains.knowledge.domain.enums import (
    CleanupStatus,
    DocumentStatus,
    MimeKind,
    ParseStatus,
    SourceKind,
    UploadStatus,
)
from ars.domains.knowledge.domain.errors import (
    CapabilityUnsupported,
    ObjectTooLarge,
    UploadMismatch,
    UploadSessionNotFound,
    UploadSessionNotOpen,
    UploadTooLarge,
)
from ars.domains.knowledge.domain.events import document_aggregate, knowledge_event
from ars.domains.knowledge.domain.models import Document, DocumentVersion
from ars.domains.knowledge.domain.ports import Clock, ObjectStore
from ars.domains.knowledge.domain.scope import AclRef
from ars.domains.knowledge.domain.upload import UploadSession
from ars.domains.knowledge.providers.capabilities import (
    CAPABILITIES,
    ProviderCapabilities,
)

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = [
    "UPLOAD_SESSION_TTL",
    "UploadService",
    "UploadSessionCreate",
    "media_type",
]

UPLOAD_SESSION_TTL = timedelta(minutes=15)


def media_type(content_type: str) -> str:
    """只比较 media type，忽略 charset 等参数。"""

    return content_type.split(";", 1)[0].strip().lower()


@dataclass(frozen=True, slots=True)
class UploadSessionCreate:
    title: str
    mime_type: str
    byte_size: int
    digest: str

    def request_mapping(self) -> dict[str, object]:
        return {
            "title": self.title,
            "mime_type": self.mime_type,
            "byte_size": self.byte_size,
            "digest": self.digest,
        }


class UploadService:
    def __init__(
        self,
        *,
        uow: KnowledgeUnitOfWork,
        clock: Clock,
        objects: ObjectStore,
        url_ttl_seconds: int,
        capabilities: ProviderCapabilities = CAPABILITIES,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._objects = objects
        self._url_ttl_seconds = url_ttl_seconds
        self._capabilities = capabilities

    async def create_session(
        self,
        principal: KnowledgePrincipal,
        kb_id: UUID,
        command: UploadSessionCreate,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        """对象 key、会话与文档标识全部由服务端生成；预签名 URL 只绑定这一个 key。"""

        require_scopes(principal, KNOWLEDGE_SCOPE)
        mime_type = self._mime_type(command.mime_type)
        if command.byte_size > self._capabilities.max_upload_bytes:
            raise UploadTooLarge(details={"max_upload_bytes": self._capabilities.max_upload_bytes})
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="create_upload_session",
            idempotency_key=idempotency_key,
            request=command.request_mapping() | {"kb_id": str(kb_id)},
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            await active_base_for_update(tx, scope, kb_id)
            now = self._clock.now()
            document_id, version_id, session_id = uuid4(), uuid4(), uuid4()
            object_key = knowledge_object_key(scope, kb_id, document_id, version_id, command.digest)
            url = self._objects.presign_put(
                key=object_key, content_type=mime_type.value, expires_in=self._url_ttl_seconds
            )
            session = UploadSession(
                caller=scope,
                kb_id=kb_id,
                document_id=document_id,
                version_id=version_id,
                upload_session_id=session_id,
                title=command.title,
                mime_type=mime_type,
                declared_byte_size=command.byte_size,
                declared_digest=command.digest,
                object_key=object_key,
                status=UploadStatus.OPEN,
                expires_at=now + UPLOAD_SESSION_TTL,
                created_at=now,
            )
            await tx.uploads.insert(session)
            return await opened.commit(
                CommandResult(
                    201,
                    upload_session_view(
                        session,
                        url=url,
                        url_expires_at=now + timedelta(seconds=self._url_ttl_seconds),
                    ),
                    False,
                )
            )

    async def complete(
        self, principal: KnowledgePrincipal, session_id: UUID, *, idempotency_key: str
    ) -> CommandResult:
        """事务外读取对象并校验声明；事务内锁 KB 与会话，只有 open 且未过期的会话能完成。"""

        require_scopes(principal, KNOWLEDGE_SCOPE)
        scope = principal.caller
        idempotent = idempotent_command(
            principal,
            operation="complete_upload",
            idempotency_key=idempotency_key,
            request={"upload_session_id": str(session_id)},
        )
        async with self._uow(scope) as tx:
            # 先预检幂等记录：已成功的完成请求重放时不再依赖对象存储的可达性与对象内容。
            replayed = await peek_idempotency(tx, scope, idempotent)
            if replayed is not None:
                return replayed
            session = await tx.uploads.get(scope, session_id)
        if session is None:
            raise UploadSessionNotFound()
        try:
            # 读取上界为声明大小 + 1：更大的对象就是 size 不匹配，而不是存储不可用。
            stored = await self._objects.get(
                key=session.object_key, max_bytes=session.declared_byte_size + 1
            )
        except ObjectTooLarge:
            raise UploadMismatch(details={"fields": ["size"]}) from None
        mismatches = _mismatches(stored.data, stored.content_type, session)
        if mismatches:
            raise UploadMismatch(details={"fields": mismatches})
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, idempotent)
            if isinstance(opened, CommandResult):
                return opened
            await active_base_for_update(tx, scope, session.kb_id)
            now = self._clock.now()
            current = await tx.uploads.get_for_update(scope, session_id)
            if current is None:
                raise UploadSessionNotFound()
            if current.status is not UploadStatus.OPEN or now >= current.expires_at:
                raise UploadSessionNotOpen(details={"status": current.status.value})
            await tx.uploads.complete(current)
            document, version = _uploaded_document(principal, current, len(stored.data), now)
            await tx.documents.insert(document)
            await tx.documents.insert_version(version)
            for event_type, payload in _version_events(current):
                await tx.events.append(
                    knowledge_event(
                        scope,
                        document_aggregate(str(current.document_id)),
                        event_type,
                        payload,
                        occurred_at=now,
                    )
                )
            return await opened.commit(
                CommandResult(201, document_view(document), False),
                document_ids=(current.document_id,),
            )

    def _mime_type(self, value: str) -> MimeKind:
        try:
            mime_type = MimeKind(value)
        except ValueError:
            raise CapabilityUnsupported("mime type is not supported by the provider") from None
        if mime_type.value not in self._capabilities.supported_mime_types:
            raise CapabilityUnsupported("mime type is not supported by the provider")
        return mime_type


def _mismatches(data: bytes, content_type: str, session: UploadSession) -> list[str]:
    fields: list[str] = []
    if len(data) != session.declared_byte_size:
        fields.append("size")
    if sha256_digest(data) != session.declared_digest:
        fields.append("digest")
    if media_type(content_type) != session.mime_type.value:
        fields.append("mime")
    return fields


def _uploaded_document(
    principal: KnowledgePrincipal, session: UploadSession, byte_size: int, now: datetime
) -> tuple[Document, DocumentVersion]:
    document = Document(
        caller=principal.caller,
        kb_id=session.kb_id,
        document_id=session.document_id,
        title=session.title,
        source_kind=SourceKind.UPLOAD,
        current_version=1,
        status=DocumentStatus.ACTIVE,
        revision=1,
        cleanup_status=CleanupStatus.NOT_REQUIRED,
        created_at=now,
        updated_at=now,
    )
    version = DocumentVersion(
        caller=principal.caller,
        kb_id=session.kb_id,
        document_id=session.document_id,
        version_id=session.version_id,
        version=1,
        content_digest=session.declared_digest,
        mime_type=session.mime_type,
        byte_size=byte_size,
        object_key=session.object_key,
        acl=AclRef.from_actor(principal.actor),
        parse_status=ParseStatus.PENDING,
        created_at=now,
    )
    return document, version


def _version_events(session: UploadSession) -> tuple[tuple[str, dict[str, object]], ...]:
    return (
        (
            "knowledge.document.created",
            {"document_id": str(session.document_id), "kb_id": str(session.kb_id), "version": 1},
        ),
        (
            "knowledge.document.version_created",
            {
                "document_id": str(session.document_id),
                "version": 1,
                "version_id": str(session.version_id),
            },
        ),
    )
