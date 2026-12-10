"""幂等响应副本：与业务写入同事务，删除文档/知识库时一并清除。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ._validation import ensure_digest, ensure_identifier, ensure_json_object, ensure_nonempty

HTTP_STATUS_MIN = 100
HTTP_STATUS_MAX = 599


@dataclass(frozen=True, slots=True)
class StoredResponse:
    operation: str
    idempotency_key: str
    request_hash: str
    status_code: int
    body: Mapping[str, object]
    principal_digest: str

    def __post_init__(self) -> None:
        ensure_nonempty(self.operation, "operation")
        ensure_identifier(self.idempotency_key, "idempotency_key")
        ensure_digest(self.request_hash, "request_hash")
        if not HTTP_STATUS_MIN <= self.status_code <= HTTP_STATUS_MAX:
            raise ValueError("status_code must be an HTTP status")
        object.__setattr__(self, "body", ensure_json_object(self.body, "body"))
        ensure_digest(self.principal_digest, "principal_digest")
