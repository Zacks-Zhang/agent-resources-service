"""进程内事务的键空间与冲突构造：供会话与仓储两个模块共用，避免互相引用。"""

from __future__ import annotations

from typing import Any

from asyncpg.exceptions import UniqueViolationError
from sqlalchemy.exc import IntegrityError

from ars.domains.model.domain.scope import CallerScope
from ars.kernel.events.models import EventDraft

Key = tuple[str, ...]
_DELETED = object()


def _event_key(draft: EventDraft) -> Key:
    return (
        draft.aggregate.domain,
        draft.aggregate.tenant_id,
        draft.aggregate.caller_id,
        draft.aggregate.aggregate_id,
    )


def _scope_key(scope: CallerScope, *parts: str) -> Key:
    return (scope.tenant_id, scope.caller_id, *parts)


def _integrity(tx: Any, table: str) -> IntegrityError:
    tx.abort()
    return IntegrityError(
        f"INSERT INTO model.{table}",
        {},
        UniqueViolationError("duplicate key value violates unique constraint"),
    )
