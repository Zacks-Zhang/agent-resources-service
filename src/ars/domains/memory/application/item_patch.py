"""PATCH 事务脚本：合法更新写新 current；过期 expected_revision 保留 competing revision。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING

from ars.domains.memory.application.item_commands import (
    ItemPatch,
    PatchCandidate,
    actor_ref,
    base_revision,
    candidate_revision,
    item_payload,
)
from ars.domains.memory.application.item_history import next_revision
from ars.domains.memory.application.unit_of_work import CommandResult, MemorySession
from ars.domains.memory.application.views import item_view
from ars.domains.memory.domain.enums import ChangeType, ItemStatus, Resolution, RevisionState
from ars.domains.memory.domain.errors import ItemNotFound, RevisionConflict
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import ItemDetail, MemoryItem

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal


async def apply_patch(
    tx: MemorySession,
    principal: MemoryPrincipal,
    detail: ItemDetail,
    command: ItemPatch,
    *,
    now: datetime,
) -> CommandResult | RevisionConflict:
    """item 已按 space → item 锁序锁定；返回冲突对象表示已写入 competing，调用方提交后再抛出。"""

    item = detail.item
    if item.status is not ItemStatus.ACTIVE:
        raise ItemNotFound()
    candidate = PatchCandidate.from_patch(item, command, now=now)
    if command.expected_revision != item.revision:
        return await _record_competing(tx, principal, item, command, candidate)
    return await _apply_update(tx, principal, detail, command, candidate)


async def _record_competing(
    tx: MemorySession,
    principal: MemoryPrincipal,
    item: MemoryItem,
    command: ItemPatch,
    candidate: PatchCandidate,
) -> RevisionConflict:
    """item 行不变；保留 pending 的 competing revision 并返回冲突。"""

    competing_revision = await next_revision(tx, principal.caller, item.item_id)
    await tx.revisions.insert(
        replace(
            candidate_revision(
                base_revision(
                    item,
                    reason=command.reason,
                    actor=actor_ref(principal),
                    created_at=candidate.created_at,
                ),
                candidate,
            ),
            revision=competing_revision,
            parent_revision=command.expected_revision,
            change_type=ChangeType.CONFLICT,
            state=RevisionState.COMPETING,
            resolution=Resolution.PENDING,
        )
    )
    await tx.events.append(
        memory_event(
            principal.caller,
            str(item.item_id),
            "memory.item.conflicted",
            item_payload(
                item,
                change_type=ChangeType.CONFLICT,
                extra={"competing_revision": competing_revision},
            ),
            occurred_at=candidate.created_at,
        )
    )
    return RevisionConflict(
        details={
            "current_revision": item.revision,
            "competing_revision": competing_revision,
        }
    )


async def _apply_update(
    tx: MemorySession,
    principal: MemoryPrincipal,
    detail: ItemDetail,
    command: ItemPatch,
    candidate: PatchCandidate,
) -> CommandResult:
    item = detail.item
    revision = await next_revision(tx, principal.caller, item.item_id)
    change_type = (
        ChangeType.INVALIDATE if candidate.status is ItemStatus.INVALIDATED else ChangeType.UPDATE
    )
    await tx.revisions.update_state(
        principal.caller,
        item.item_id,
        item.revision,
        state=RevisionState.SUPERSEDED,
        resolution=Resolution.ACCEPTED,
    )
    patched = replace(
        item,
        content=candidate.content,
        valid_from=candidate.valid_from,
        valid_until=candidate.valid_until,
        importance=candidate.importance,
        status=candidate.status,
        revision=revision,
        updated_at=candidate.created_at,
    )
    await tx.items.update(patched, expected_revision=item.revision)
    await tx.revisions.insert(
        replace(
            candidate_revision(
                base_revision(
                    item,
                    reason=command.reason,
                    actor=actor_ref(principal),
                    created_at=candidate.created_at,
                ),
                candidate,
            ),
            revision=revision,
            parent_revision=item.revision,
            change_type=change_type,
        )
    )
    await tx.events.append(
        memory_event(
            principal.caller,
            str(item.item_id),
            "memory.item.updated",
            item_payload(
                patched,
                change_type=change_type,
                extra={"previous_revision": item.revision},
            ),
            occurred_at=candidate.created_at,
        )
    )
    return CommandResult(
        status_code=200, body=item_view(patched, detail.provenance), replayed=False
    )
