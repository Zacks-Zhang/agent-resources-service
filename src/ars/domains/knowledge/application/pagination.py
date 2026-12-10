"""有界 keyset 列表的 HMAC cursor：绑定操作、过滤、caller、授权上下文与视图摘要。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from uuid import UUID

from ars.contracts.cursor import CursorContext, CursorError, decode_cursor, encode_cursor
from ars.domains.knowledge.domain.errors import InvalidCursor
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = [
    "CURSOR_TTL",
    "DOCUMENTS_OPERATION",
    "KNOWLEDGE_BASES_OPERATION",
    "cursor_after",
    "cursor_context",
    "list_page",
]

CURSOR_TTL = timedelta(minutes=15)
KNOWLEDGE_BASES_OPERATION = "list_knowledge_bases"
DOCUMENTS_OPERATION = "list_documents"
_SORT = (
    {
        "name": "id",
        "direction": "asc",
        "nulls": "last",
        "value_type": "string",
        "unique_immutable": True,
    },
)


def cursor_context(
    principal: KnowledgePrincipal,
    *,
    operation: str,
    filters: Mapping[str, object],
    view_digest: str,
) -> CursorContext:
    """cursor 绑定 caller、授权上下文、操作、过滤与视图摘要；任一不同即拒绝续页。"""

    return CursorContext(
        operation=operation,
        sort_version="1",
        filter_digest=digest(dict(filters)),
        tenant_id=principal.caller.tenant_id,
        caller_id=principal.caller.caller_id,
        authz_context_hash=principal.authz_context_hash,
        snapshot_or_view_digest=view_digest,
    )


def cursor_after(
    key: bytes, token: str | None, context: CursorContext, *, now: datetime
) -> UUID | None:
    """解码并校验 cursor；非法、过期或跨上下文一律 400 invalid_cursor。"""

    if token is None:
        return None
    try:
        payload = decode_cursor(token, key, expected=context, now=now)
        return UUID(str(payload["keyset"][0]))
    except (CursorError, ValueError, TypeError):
        raise InvalidCursor() from None


def list_page(
    key: bytes,
    context: CursorContext,
    items: Sequence[tuple[UUID, dict[str, object]]],
    *,
    limit: int,
    now: datetime,
) -> dict[str, object]:
    """多取一行判断是否还有下一页；cursor 只在确有后续页时签发。"""

    page = items[:limit]
    next_cursor: str | None = None
    if len(items) > limit and page:
        next_cursor = encode_cursor(
            {
                "schema_version": "ars-list-cursor/v1",
                "operation": context.operation,
                "sort_version": context.sort_version,
                "filter_digest": context.filter_digest,
                "tenant_id": context.tenant_id,
                "caller_id": context.caller_id,
                "authz_context_hash": context.authz_context_hash,
                "snapshot_or_view_digest": context.snapshot_or_view_digest,
                "expires_at": _timestamp(now + CURSOR_TTL),
                "sort": list(_SORT),
                "keyset": [str(page[-1][0])],
            },
            key,
        )
    return {
        "items": [view for _, view in page],
        "next_cursor": next_cursor,
    }


def _timestamp(value: datetime) -> str:
    return value.astimezone(tz=UTC).isoformat().replace("+00:00", "Z")
