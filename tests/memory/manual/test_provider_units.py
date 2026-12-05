"""MemoryProviderSPI v1：惰性导出、默认 provider 的委托与显式拒绝。"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import CALLER_A, NOW, MemoryStack, caller_only_principal, db
from sqlalchemy import text

from ars.domains.memory import providers
from ars.domains.memory.api.auth import MemoryPrincipal
from ars.domains.memory.application.episodes import EpisodeAppend
from ars.domains.memory.application.item_commands import ItemCreate, ItemPatch
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.domain import ActorKind, ExternalCleanup, ItemKind, Sensitivity
from ars.domains.memory.domain.errors import InvalidRequest
from ars.domains.memory.providers import (
    BuiltinMemoryProvider,
    MemoryProviderSPI,
    NoExternalMemoryProvider,
    ProviderCapabilities,
)

pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"


def test_lazy_exports_resolve_and_reject_unknown_names() -> None:
    assert providers.BuiltinMemoryProvider is BuiltinMemoryProvider
    assert providers.MemoryProviderSPI is MemoryProviderSPI
    assert providers.NoExternalMemoryProvider is NoExternalMemoryProvider
    assert providers.ProviderCapabilities is ProviderCapabilities
    with pytest.raises(AttributeError, match="has no attribute 'Missing'"):
        _ = providers.Missing


@pytest.mark.asyncio
async def test_no_external_provider_reports_nothing_to_clean() -> None:
    outcome = await NoExternalMemoryProvider().forget(
        CALLER_A, space_id=SPACE, item_ids=(UUID(int=1),)
    )
    assert outcome is ExternalCleanup.NOT_REQUIRED


async def _space(principal: MemoryPrincipal, stack: MemoryStack) -> None:
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )


@pytest.mark.asyncio
async def test_builtin_provider_delegates_every_operation(stack: MemoryStack) -> None:
    principal = await caller_only_principal()
    provider = BuiltinMemoryProvider(stack.services)
    assert isinstance(provider, MemoryProviderSPI)
    assert provider.capabilities() is providers.builtin.CAPABILITIES
    await _space(principal, stack)
    episode = await provider.appendEpisode(
        principal,
        EpisodeAppend(
            space_id=SPACE,
            actor_kind=ActorKind.USER,
            actor_ref="user-1",
            occurred_at=NOW,
            source_ref="chat://1",
            sensitivity=Sensitivity.NORMAL,
            content="原始记录",
        ),
        idempotency_key="ep-1",
    )
    assert episode.status_code == HTTPStatus.CREATED
    created = await provider.upsertItem(
        principal,
        item_id=None,
        command=ItemCreate(
            space_id=SPACE,
            kind=ItemKind.SEMANTIC,
            content="provider 创建",
            valid_from=NOW,
            valid_until=None,
            importance=1,
        ),
        idempotency_key="item-1",
    )
    item_id = UUID(str(created.body["item_id"]))
    patched = await provider.upsertItem(
        principal,
        item_id=item_id,
        command=ItemPatch(expected_revision=1, reason="via provider", content="provider 修订"),
        idempotency_key="patch-1",
    )
    assert patched.status_code == HTTPStatus.OK
    assert (await provider.getItem(principal, item_id))["content"] == "provider 修订"
    revisions = await provider.listRevisions(principal, item_id)
    revision_views = cast(list[dict[str, Any]], revisions["revisions"])
    assert [revision["revision"] for revision in revision_views] == [1, 2]
    page = await provider.search(
        principal,
        SearchRequest(
            space_id=SPACE,
            as_of=None,
            valid_only=False,
            top_k=10,
            query="provider",
            kind=None,
            user=None,
            agent=None,
            session=None,
        ),
    )
    items = cast(list[dict[str, Any]], page["items"])
    assert [item["content"] for item in items] == ["provider 修订"]
    with pytest.raises(InvalidRequest):
        await provider.consolidate(principal, space_id=SPACE)
    with pytest.raises(InvalidRequest, match="requires an ItemCreate"):
        await provider.upsertItem(
            principal,
            item_id=None,
            command=ItemPatch(expected_revision=1, reason="x", content="y"),
            idempotency_key="bad-1",
        )
    with pytest.raises(InvalidRequest, match="requires an ItemPatch"):
        await provider.upsertItem(
            principal,
            item_id=item_id,
            command=ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content="z",
                valid_from=NOW,
                valid_until=None,
                importance=1,
            ),
            idempotency_key="bad-2",
        )
    exported = await provider.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    assert exported.task.space_id == SPACE
    forgotten = await provider.forget(
        principal, space_id=SPACE, reason="cleanup", idempotency_key="forget-1"
    )
    assert forgotten.task.space_id == SPACE
    async with db(stack).admin_engine.connect() as connection:
        statuses = await connection.execute(
            text("SELECT status FROM memory.memory_spaces WHERE space_id = :space_id"),
            {"space_id": SPACE},
        )
    assert statuses.scalar_one() == "forgotten"


def test_capabilities_are_frozen_values() -> None:
    capabilities = BuiltinMemoryProvider(cast(Any, None)).capabilities()
    assert capabilities == ProviderCapabilities(
        provider_id="builtin-memory",
        protocol_version="1.0.0",
        supports_vector_search=False,
        supports_extraction=False,
        supports_external_forget=False,
        max_top_k=100,
    )
