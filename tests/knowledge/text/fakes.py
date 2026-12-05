"""服务层/基础设施直调测试共享的替身：假会话、假对象存储、可注入故障的 S3 子类与身份快照会话。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, cast
from uuid import UUID

from knowledge.text.support import CALLER_A, NOW

from ars.domains.knowledge.domain import (
    CallerScope,
    CleanupStatus,
    Document,
    DocumentStatus,
    ObjectTooLarge,
    ObjectUnavailable,
    SourceKind,
    StoredResponse,
)
from ars.domains.knowledge.domain.ports import ObjectStore, StoredObject
from ars.domains.knowledge.infrastructure import S3ObjectStore
from ars.kernel.identity import AuthenticatedCaller

DIGEST = "sha256:" + "d" * 64


class NullSession:
    """所有查询都返回空结果的 AsyncSession 替身（供仓储单元测试）。"""

    async def execute(self, statement: Any, params: Any = None) -> Any:
        del statement, params
        return NullResult()

    async def scalar(self, statement: Any, params: Any = None) -> Any:
        del statement, params
        return None

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


class NullResult:
    def mappings(self) -> Any:
        return self

    def one_or_none(self) -> None:
        return None

    def all(self) -> list[Any]:
        return []

    @property
    def rowcount(self) -> int:
        return 0


@dataclass
class RecordingSession:
    """记录 execute 的 SQL 与参数，并按预设返回行或 rowcount。"""

    rows: list[Mapping[str, Any]] = field(default_factory=list)
    affected: int = 1
    statements: list[tuple[str, Any]] = field(default_factory=list)
    scalars: list[Any] = field(default_factory=list)

    async def execute(self, statement: Any, params: Any = None) -> Any:
        self.statements.append((str(statement), params))
        return RecordingResult(list(self.rows), self.affected)

    async def scalar(self, statement: Any, params: Any = None) -> Any:
        self.statements.append((str(statement), params))
        return self.scalars.pop(0) if self.scalars else None


@dataclass
class RecordingResult:
    rows: list[Mapping[str, Any]]
    affected: int

    def mappings(self) -> Any:
        return self

    def one_or_none(self) -> Any:
        return self.rows[0] if self.rows else None

    def all(self) -> list[Mapping[str, Any]]:
        return self.rows

    @property
    def rowcount(self) -> int:
        return self.affected


def snapshot_session(snapshot: dict[str, Any] | None = None) -> Any:
    """IdentityRepository._snapshot 需要的会话：scalar 返回一个空的 caller 作用域快照。"""

    empty = snapshot or {
        "tenant_id": CALLER_A.tenant_id,
        "caller_id": CALLER_A.caller_id,
        "requested_client_id": CALLER_A.caller_id,
        "signing_keys": [],
        "sessions": [],
        "delegations": [],
        "issuer_scopes": [],
    }

    class _Session:
        async def scalar(self, statement: Any, params: Any = None) -> Any:
            del statement, params
            return empty

    return _Session()


def snapshot_factory(snapshot: dict[str, Any] | None = None) -> Any:
    session = snapshot_session(snapshot)
    return cast(Any, lambda: _SessionContext(session))


class _SessionContext:
    def __init__(self, session: Any) -> None:
        self._session = session

    async def __aenter__(self) -> Any:
        return self._session

    async def __aexit__(self, *exc: Any) -> None:
        return None


def authenticated_caller() -> AuthenticatedCaller:
    return AuthenticatedCaller(
        tenant_id=CALLER_A.tenant_id,
        caller_id=CALLER_A.caller_id,
        client_id=CALLER_A.caller_id,
        scopes=("knowledge:caller",),
        credential_generation_digest=DIGEST,
        not_after=NOW,
    )


@dataclass
class FailingStore:
    """按方法注入异常的对象存储；其余委托 inner。"""

    inner: ObjectStore | None = None
    put_error: Exception | None = None
    get_error: Exception | None = None
    delete_error: Exception | None = None
    deleted_keys: list[str] = field(default_factory=list)

    def presign_put(self, *, key: str, content_type: str, expires_in: int) -> str:
        assert self.inner is not None
        return self.inner.presign_put(key=key, content_type=content_type, expires_in=expires_in)

    async def put(self, *, key: str, content: bytes, content_type: str) -> None:
        if self.put_error is not None:
            raise self.put_error
        assert self.inner is not None
        await self.inner.put(key=key, content=content, content_type=content_type)

    async def get(self, *, key: str, max_bytes: int) -> StoredObject:
        if self.get_error is not None:
            raise self.get_error
        assert self.inner is not None
        return await self.inner.get(key=key, max_bytes=max_bytes)

    async def delete(self, *, key: str) -> str:
        self.deleted_keys.append(key)
        if self.delete_error is not None:
            raise self.delete_error
        if self.inner is None:
            return "deleted"
        return await self.inner.delete(key=key)


@dataclass(frozen=True)
class ScriptedStore:
    """完全离线的对象存储：按 key 返回预设字节与 Content-Type，记录删除。"""

    objects: dict[str, tuple[bytes, str]] = field(default_factory=dict)
    deleted: list[str] = field(default_factory=list)

    def presign_put(self, *, key: str, content_type: str, expires_in: int) -> str:
        del key, content_type, expires_in
        return "http://offline/put"

    async def put(self, *, key: str, content: bytes, content_type: str) -> None:
        self.objects[key] = (content, content_type)

    async def get(self, *, key: str, max_bytes: int) -> StoredObject:
        data, content_type = self.objects[key]
        if len(data) > max_bytes:
            raise ObjectTooLarge("object exceeds the bounded read")
        return StoredObject(data=data, content_type=content_type)

    async def delete(self, *, key: str) -> str:
        self.deleted.append(key)
        return "deleted"


def stored_response(operation: str = "create_document_from_text") -> StoredResponse:
    return StoredResponse(
        operation=operation,
        idempotency_key="key-1",
        request_hash=DIGEST,
        status_code=201,
        body={"document_id": "00000000-0000-0000-0000-000000000001"},
        principal_digest=DIGEST,
    )


def active_document(kb_id: Any = None) -> Document:
    return Document(
        caller=CallerScope(CALLER_A.tenant_id, CALLER_A.caller_id),
        kb_id=kb_id or UUID(int=501),
        document_id=UUID(int=502),
        title="替身文档",
        source_kind=SourceKind.TEXT,
        current_version=1,
        status=DocumentStatus.ACTIVE,
        revision=1,
        cleanup_status=CleanupStatus.NOT_REQUIRED,
        created_at=NOW,
        updated_at=NOW,
    )


class StubS3(S3ObjectStore):
    """用预设响应替换网络发送，覆盖非 2xx/404 等分支；不访问真实 MinIO。"""

    def __init__(self, responses: list[Any]) -> None:
        super().__init__("http://127.0.0.1:1", "bucket", "key", "secret")
        self._responses = responses
        self.sent: list[str] = []

    async def _send(self, method: str, url: Any, headers: dict[str, str], content: bytes) -> Any:
        self.sent.append(method)
        return self._responses.pop(0)


def unavailable() -> ObjectUnavailable:
    return ObjectUnavailable("object storage request failed (ConnectError)")


def sub(value: object, key: str) -> Any:
    """按线上 JSON 视图形状读取字段；视图是 JSON object，运行时形状由契约测试保证。"""

    return cast(dict[str, Any], value)[key]


def items(value: object, key: str) -> list[Any]:
    return cast(list[Any], sub(value, key))


__all__ = [
    "DIGEST",
    "FailingStore",
    "NullSession",
    "RecordingSession",
    "ScriptedStore",
    "StubS3",
    "active_document",
    "authenticated_caller",
    "snapshot_factory",
    "snapshot_session",
    "stored_response",
    "sub",
    "items",
    "unavailable",
]
