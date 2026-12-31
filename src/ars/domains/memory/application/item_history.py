"""Item 读取与历史写入脚本：可见性读取、space → item 锁序、tombstone 与 competing 解决。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING, cast
from uuid import UUID, uuid4

from ars.domains.memory.application.item_commands import (
    RevisionResolve,
    actor_ref,
    base_revision,
    item_payload,
)
from ars.domains.memory.application.unit_of_work import CommandResult, MemorySession
from ars.domains.memory.application.views import item_view, problem_body, revision_list_view
from ars.domains.memory.domain._validation import ensure_bounded
from ars.domains.memory.domain.enums import (
    ChangeType,
    ItemStatus,
    Resolution,
    RevisionState,
    SpaceStatus,
)
from ars.domains.memory.domain.errors import (
    InvalidRequest,
    ItemNotFound,
    RevisionConflict,
    RevisionNotFound,
)
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import ItemDetail, MemoryItem, MemoryRevision, MemorySpace
from ars.domains.memory.domain.scope import CallerScope, MemoryScopeRef

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal

ITEM_DELETE = "item_delete"
MAX_BIGINT = 9_223_372_036_854_775_807


@dataclass(frozen=True, slots=True)
class _Acceptance:
    """接受 competing revision 所需的执行上下文。"""

    scope: CallerScope
    actor: str
    command: RevisionResolve
    now: datetime


@dataclass(frozen=True, slots=True)
class ForgetContext:
    """tombstone 的审计原因：稳定 reason_code 加可选的任务引用，正文不进入事件。"""

    reason: str
    reason_code: str
    task_id: UUID | None = None


async def next_revision(tx: MemorySession, scope: CallerScope, item_id: UUID) -> int:
    """调用方已持 item 行锁；competing 可能占用后续编号，由仓储取 MAX+1（允许跳号）。"""

    return await tx.revisions.next_revision(scope, item_id)


def conflict_result(conflict: RevisionConflict) -> CommandResult:
    """把领域冲突转为可幂等存储的 problem 视图；提交后由调用方重新抛出。"""

    body = problem_body(conflict, request_id=uuid4().hex)
    return CommandResult(status_code=conflict.status_code, body=body, replayed=False)


async def forget_item(
    tx: MemorySession,
    principal: MemoryPrincipal,
    item: MemoryItem,
    context: ForgetContext,
    *,
    now: datetime,
) -> MemoryItem:
    """item 删除与空间遗忘共用：旧 current→superseded，新 forget revision，item tombstone。"""

    scope = principal.caller
    await tx.revisions.update_state(
        scope,
        item.item_id,
        item.revision,
        state=RevisionState.SUPERSEDED,
        resolution=Resolution.ACCEPTED,
    )
    revision = await next_revision(tx, scope, item.item_id)
    forgotten = replace(
        item,
        status=ItemStatus.FORGOTTEN,
        tombstoned_at=now,
        revision=revision,
        updated_at=now,
    )
    await tx.items.update(forgotten, expected_revision=item.revision)
    await tx.revisions.insert(
        replace(
            base_revision(item, reason=context.reason, actor=actor_ref(principal), created_at=now),
            revision=forgotten.revision,
            parent_revision=item.revision,
            change_type=ChangeType.FORGET,
            item_status=ItemStatus.FORGOTTEN,
        )
    )
    extra: dict[str, object] = {"reason_code": context.reason_code}
    if context.task_id is not None:
        extra["task_id"] = str(context.task_id)
    await tx.events.append(
        memory_event(
            scope,
            str(item.item_id),
            "memory.item.forgotten",
            item_payload(forgotten, change_type=ChangeType.FORGET, extra=extra),
            occurred_at=now,
        )
    )
    return forgotten


async def item_space_id(
    tx: MemorySession, scope: CallerScope, item_id: UUID, *, visibility: MemoryScopeRef | None
) -> str:
    """无锁读取 item 取 space_id，供幂等记录与后续 space → item 锁序使用。

    visibility 为 None 表示管理员 caller 级语义：不按 actor 可见性过滤，存在性以 revision 日志为准。
    """

    if visibility is None:
        first = await tx.revisions.first(scope, item_id)
        if first is None:
            raise ItemNotFound()
        return first.space_id
    hint = await tx.items.get(scope, item_id, visibility=visibility)
    if hint is None:
        raise ItemNotFound()
    return hint.item.space_id


async def lock_item(
    tx: MemorySession,
    principal: MemoryPrincipal,
    item_id: UUID,
    *,
    visibility: MemoryScopeRef | None,
) -> tuple[MemorySpace, MemoryItem]:
    """锁序 space → item：先锁空间行，再按可见性锁 item，与 forget/export 顺序一致。

    管理员路径（visibility=None）通过 list_unforgotten_for_update 在 caller 级定位并锁定 item。
    """

    scope = principal.caller
    space_id = await item_space_id(tx, scope, item_id, visibility=visibility)
    # 有 revision 的 item 其 space 受外键保护必然存在。
    space = cast(MemorySpace, await tx.spaces.get_for_update(scope, space_id))
    if space.status is not SpaceStatus.ACTIVE:
        raise ItemNotFound()
    if visibility is None:
        candidates = await tx.items.list_unforgotten_for_update(scope, space_id)
        item = next((entry for entry in candidates if entry.item_id == item_id), None)
    else:
        item = await tx.items.get_for_update(scope, item_id, visibility=visibility)
    if item is None:
        raise ItemNotFound()
    return space, item


async def visible_item(
    tx: MemorySession, principal: MemoryPrincipal, item_id: UUID
) -> dict[str, object]:
    """按已验证 actor 可见性读取；forgotten/tombstoned 或空间已遗忘一律 not found。"""

    scope = principal.caller
    visibility = MemoryScopeRef.from_actor(principal.actor)
    detail = await tx.items.get(scope, item_id, visibility=visibility)
    space = await tx.spaces.get(scope, detail.item.space_id) if detail is not None else None
    if (
        detail is None
        or detail.item.status is ItemStatus.FORGOTTEN
        or space is None
        or space.status is not SpaceStatus.ACTIVE
    ):
        raise ItemNotFound()
    return item_view(detail.item, detail.provenance)


async def list_revisions(
    tx: MemorySession,
    principal: MemoryPrincipal,
    item_id: UUID,
    *,
    after_revision: int = 0,
    page_size: int = 100,
) -> dict[str, object]:
    """审计读取：forgotten item 的 revision（含 competing）按 revision keyset 分页仍有界可读。

    空间遗忘后仓储层会隐藏 item 行，存在性因此以该 caller 的 revision 日志为准（RLS 隔离）：
    空页经首行查询区分 404 与 after_revision 越界的空页。
    """

    try:
        ensure_bounded(after_revision, "after_revision", minimum=0, maximum=MAX_BIGINT)
        ensure_bounded(page_size, "page_size", minimum=1, maximum=100)
    except ValueError as error:
        raise InvalidRequest(str(error)) from None
    rows = await tx.revisions.list_page(
        principal.caller, item_id, after_revision=after_revision, page_size=page_size
    )
    if not rows:
        first = await tx.revisions.first(principal.caller, item_id)
        if first is None:
            raise ItemNotFound()
        return revision_list_view(item_id, (), None)
    has_more = len(rows) > page_size
    page = rows[:page_size]
    next_after_revision = page[-1].revision if has_more else None
    return revision_list_view(item_id, page, next_after_revision)


async def resolve_item(
    tx: MemorySession,
    principal: MemoryPrincipal,
    item: MemoryItem,
    command: RevisionResolve,
    *,
    now: datetime,
) -> dict[str, object] | RevisionConflict:
    """accepted：以 competing 内容生成新 current；rejected：只标记，item 不变。

    item 已由调用方按 space → item 锁序锁定（forgotten 已被 lock_item 过滤）；
    expected_current_revision 不匹配时返回冲突对象，由调用方写入 409 幂等记录后再抛出。
    """

    scope = principal.caller
    item_id = item.item_id
    competing = await tx.revisions.get(scope, item_id, command.revision)
    if (
        competing is None
        or competing.state is not RevisionState.COMPETING
        or competing.resolution is not Resolution.PENDING
    ):
        raise RevisionNotFound()
    detail = cast(ItemDetail, await tx.items.get(scope, item_id, visibility=item.scope))
    if command.resolution is Resolution.REJECTED:
        await tx.revisions.update_state(
            scope,
            item_id,
            command.revision,
            state=RevisionState.COMPETING,
            resolution=Resolution.REJECTED,
        )
        resolved = item
    else:
        if item.status is not ItemStatus.ACTIVE:
            raise ItemNotFound()
        if command.expected_current_revision != item.revision:
            return RevisionConflict(details={"current_revision": item.revision})
        resolved = await _accept(
            tx,
            detail,
            competing,
            _Acceptance(
                scope=scope,
                actor=actor_ref(principal),
                command=command,
                now=now,
            ),
        )
    await tx.events.append(
        memory_event(
            scope,
            str(item_id),
            "memory.item.revision_resolved",
            item_payload(
                resolved,
                change_type=ChangeType.RESOLVE,
                extra={
                    "resolved_revision": command.revision,
                    "resolution": command.resolution.value,
                },
            ),
            occurred_at=now,
        )
    )
    return item_view(resolved, detail.provenance)


async def _accept(
    tx: MemorySession,
    detail: ItemDetail,
    competing: MemoryRevision,
    acceptance: _Acceptance,
) -> MemoryItem:
    item = detail.item
    scope, command, now = acceptance.scope, acceptance.command, acceptance.now
    await tx.revisions.update_state(
        scope,
        item.item_id,
        item.revision,
        state=RevisionState.SUPERSEDED,
        resolution=Resolution.ACCEPTED,
    )
    await tx.revisions.update_state(
        scope,
        item.item_id,
        command.revision,
        state=RevisionState.COMPETING,
        resolution=Resolution.ACCEPTED,
    )
    revision = await next_revision(tx, scope, item.item_id)
    accepted = replace(
        item,
        content=competing.content,
        valid_from=competing.valid_from,
        valid_until=competing.valid_until,
        importance=competing.importance,
        status=competing.item_status,
        revision=revision,
        updated_at=now,
    )
    await tx.items.update(accepted, expected_revision=item.revision)
    await tx.revisions.insert(
        replace(
            base_revision(item, reason=command.reason, actor=acceptance.actor, created_at=now),
            revision=accepted.revision,
            parent_revision=item.revision,
            change_type=ChangeType.RESOLVE,
            content=competing.content,
            valid_from=competing.valid_from,
            valid_until=competing.valid_until,
            importance=competing.importance,
            item_status=competing.item_status,
        )
    )
    return accepted
