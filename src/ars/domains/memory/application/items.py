"""MemoryItem 用例门面：创建、读取、PATCH、删除、审计与解决。

锁序统一为 space → item（与 forget/export 一致）；读取按已验证 actor 的可见性收窄，
同 caller 内 CALLER_ONLY 或其他 actor 对 actor 绑定 item 得到不可区分的 ItemNotFound。
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, cast
from uuid import UUID, uuid4

from ars.domains.memory.application.access import MEMORY_ADMIN_SCOPE, MEMORY_SCOPE, require_scopes
from ars.domains.memory.application.item_commands import (
    ItemCreate,
    ItemPatch,
    RevisionResolve,
    actor_ref,
    base_revision,
    ensure_window,
    item_payload,
    new_provenance,
)
from ars.domains.memory.application.item_history import (
    ITEM_DELETE,
    ForgetContext,
    conflict_result,
    forget_item,
    item_space_id,
    list_revisions,
    lock_item,
    resolve_item,
    visible_item,
)
from ars.domains.memory.application.item_patch import apply_patch
from ars.domains.memory.application.spaces import touch_space
from ars.domains.memory.application.unit_of_work import (
    CommandResult,
    IdempotentCommand,
    MemorySession,
    MemoryUnitOfWork,
    execute_idempotent,
    open_idempotency,
    stored_error,
)
from ars.domains.memory.application.views import item_view
from ars.domains.memory.domain.enums import (
    ChangeType,
    ItemStatus,
    ProvenanceKind,
    SpaceStatus,
)
from ars.domains.memory.domain.errors import (
    EpisodeNotFound,
    RevisionConflict,
    SpaceNotActive,
    SpaceNotFound,
)
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import ItemDetail, MemoryItem, Provenance
from ars.domains.memory.domain.ports import Clock
from ars.domains.memory.domain.scope import CallerScope, MemoryScopeRef

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal


class ItemService:
    def __init__(self, *, uow: MemoryUnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def create(
        self, principal: MemoryPrincipal, command: ItemCreate, *, idempotency_key: str
    ) -> CommandResult:
        require_scopes(principal, MEMORY_SCOPE)
        async with self._uow(principal.caller) as tx:
            return await execute_idempotent(
                tx,
                principal.caller,
                command=IdempotentCommand(
                    operation="item.create",
                    idempotency_key=idempotency_key,
                    request=command.request_mapping(),
                    principal_digest=principal.owner_digest,
                    space_id=command.space_id,
                ),
                action=lambda: self._create(tx, principal, command),
            )

    async def _create(
        self, tx: MemorySession, principal: MemoryPrincipal, command: ItemCreate
    ) -> CommandResult:
        scope = principal.caller
        space = await tx.spaces.get_for_update(scope, command.space_id)
        if space is None:
            raise SpaceNotFound()
        if space.status is not SpaceStatus.ACTIVE:
            raise SpaceNotActive()
        ensure_window(command.valid_from, command.valid_until)
        now = self._clock.now()
        await touch_space(tx, scope, space, now=now)
        provenance = tuple(new_provenance(spec) for spec in command.provenance)
        await self._verify_episodes(tx, scope, command.space_id, provenance)
        item = MemoryItem(
            caller=scope,
            space_id=command.space_id,
            item_id=uuid4(),
            kind=command.kind,
            content=command.content,
            scope=MemoryScopeRef.from_actor(principal.actor),
            valid_from=command.valid_from,
            valid_until=command.valid_until,
            importance=command.importance,
            status=ItemStatus.ACTIVE,
            revision=1,
            observed_at=now,
            created_at=now,
            updated_at=now,
        )
        await tx.items.insert(item, provenance)
        await tx.revisions.insert(
            base_revision(item, reason="created", actor=actor_ref(principal), created_at=now)
        )
        await tx.events.append(
            memory_event(
                scope,
                str(item.item_id),
                "memory.item.created",
                item_payload(
                    item,
                    change_type=ChangeType.CREATE,
                    extra={"provenance_count": len(provenance)},
                ),
                occurred_at=now,
            )
        )
        return CommandResult(status_code=201, body=item_view(item, provenance), replayed=False)

    async def _verify_episodes(
        self,
        tx: MemorySession,
        scope: CallerScope,
        space_id: str,
        provenance: Sequence[Provenance],
    ) -> None:
        for entry in provenance:
            if entry.source_kind is not ProvenanceKind.EPISODE:
                continue
            # Provenance 模型保证 EPISODE 来源必带 episode_id。
            episode = await tx.episodes.get(scope, cast(UUID, entry.episode_id))
            if episode is None or episode.space_id != space_id:
                raise EpisodeNotFound()

    async def get(self, principal: MemoryPrincipal, item_id: UUID) -> dict[str, object]:
        require_scopes(principal, MEMORY_SCOPE)
        async with self._uow(principal.caller) as tx:
            return await visible_item(tx, principal, item_id)

    async def patch(
        self,
        principal: MemoryPrincipal,
        item_id: UUID,
        command: ItemPatch,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        require_scopes(principal, MEMORY_SCOPE)
        result = await self._patch_transaction(principal, item_id, command, idempotency_key)
        conflict = stored_error(result)
        if conflict is not None:
            raise conflict
        return result

    async def _patch_transaction(
        self,
        principal: MemoryPrincipal,
        item_id: UUID,
        command: ItemPatch,
        idempotency_key: str,
    ) -> CommandResult:
        """competing revision、事件与 409 幂等记录同事务提交；调用方在提交后再抛出冲突。"""

        visibility = MemoryScopeRef.from_actor(principal.actor)
        scope = principal.caller
        async with self._uow(scope) as tx:
            space_id = await item_space_id(tx, scope, item_id, visibility=visibility)
            opened = await open_idempotency(
                tx,
                scope,
                IdempotentCommand(
                    operation="item.patch",
                    idempotency_key=idempotency_key,
                    request={"item_id": str(item_id), **command.request_mapping()},
                    principal_digest=principal.owner_digest,
                    space_id=space_id,
                ),
            )
            if isinstance(opened, CommandResult):
                return opened
            space, item = await lock_item(tx, principal, item_id, visibility=visibility)
            detail = await self._detail(tx, scope, item)
            now = self._clock.now()
            outcome = await apply_patch(tx, principal, detail, command, now=now)
            if isinstance(outcome, RevisionConflict):
                return await opened.commit(conflict_result(outcome))
            await touch_space(tx, scope, space, now=now)
            return await opened.commit(outcome)

    async def delete(
        self, principal: MemoryPrincipal, item_id: UUID, *, reason: str, idempotency_key: str
    ) -> CommandResult:
        require_scopes(principal, MEMORY_SCOPE)
        visibility = MemoryScopeRef.from_actor(principal.actor)
        scope = principal.caller
        async with self._uow(scope) as tx:
            space_id = await item_space_id(tx, scope, item_id, visibility=visibility)
            opened = await open_idempotency(
                tx,
                scope,
                IdempotentCommand(
                    operation="item.delete",
                    idempotency_key=idempotency_key,
                    request={"item_id": str(item_id), "reason": reason},
                    principal_digest=principal.owner_digest,
                    space_id=space_id,
                ),
            )
            if isinstance(opened, CommandResult):
                return opened
            space, item = await lock_item(tx, principal, item_id, visibility=visibility)
            detail = await self._detail(tx, scope, item)
            now = self._clock.now()
            if item.status is ItemStatus.FORGOTTEN:
                return await opened.commit(
                    CommandResult(
                        status_code=200, body=item_view(item, detail.provenance), replayed=False
                    )
                )
            forgotten = await forget_item(
                tx,
                principal,
                item,
                ForgetContext(reason=reason, reason_code=ITEM_DELETE),
                now=now,
            )
            await touch_space(tx, scope, space, now=now)
            body = item_view(forgotten, detail.provenance)
            return await opened.commit(CommandResult(status_code=200, body=body, replayed=False))

    async def _detail(self, tx: MemorySession, scope: CallerScope, item: MemoryItem) -> ItemDetail:
        """已锁 item 的 detail：provenance 按 item 批量读取（同一事务、同一 RLS 作用域）。"""

        provenance = await tx.items.provenance_for_items(scope, (item.item_id,))
        return ItemDetail(item, provenance.get(item.item_id, ()))

    async def revisions(
        self,
        principal: MemoryPrincipal,
        item_id: UUID,
        *,
        after_revision: int = 0,
        page_size: int = 100,
    ) -> dict[str, object]:
        """管理员审计：caller 级 keyset 分页读取 revision（含 competing）。"""

        require_scopes(principal, MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)
        async with self._uow(principal.caller) as tx:
            return await list_revisions(
                tx, principal, item_id, after_revision=after_revision, page_size=page_size
            )

    async def resolve(
        self,
        principal: MemoryPrincipal,
        item_id: UUID,
        command: RevisionResolve,
        *,
        idempotency_key: str,
    ) -> CommandResult:
        """管理员解决 competing revision：caller 级管理语义，读取不按 actor 可见性收窄。"""

        require_scopes(principal, MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)
        result = await self._resolve_transaction(principal, item_id, command, idempotency_key)
        conflict = stored_error(result)
        if conflict is not None:
            raise conflict
        return result

    async def _resolve_transaction(
        self,
        principal: MemoryPrincipal,
        item_id: UUID,
        command: RevisionResolve,
        idempotency_key: str,
    ) -> CommandResult:
        scope = principal.caller
        async with self._uow(scope) as tx:
            space_id = await item_space_id(tx, scope, item_id, visibility=None)
            opened = await open_idempotency(
                tx,
                scope,
                IdempotentCommand(
                    operation="item.resolve",
                    idempotency_key=idempotency_key,
                    request={"item_id": str(item_id), **command.request_mapping()},
                    principal_digest=principal.owner_digest,
                    space_id=space_id,
                ),
            )
            if isinstance(opened, CommandResult):
                return opened
            space, item = await lock_item(tx, principal, item_id, visibility=None)
            now = self._clock.now()
            outcome = await resolve_item(tx, principal, item, command, now=now)
            if isinstance(outcome, RevisionConflict):
                return await opened.commit(conflict_result(outcome))
            await touch_space(tx, scope, space, now=now)
            return await opened.commit(CommandResult(status_code=200, body=outcome, replayed=False))
