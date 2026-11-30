from __future__ import annotations

from collections.abc import AsyncIterator

import pytest_asyncio
from integration.plugin_trust.runtime import (
    DATABASE,
    LOCAL_PASSWORD,
    PluginTrustPostgres,
    plugin_trust_postgres,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

__all__ = ["plugin_trust_postgres"]


@pytest_asyncio.fixture(autouse=True)
async def clean_plugin_trust(
    plugin_trust_postgres: PluginTrustPostgres,
) -> AsyncIterator[None]:
    engine = create_async_engine(
        f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}"
        f"@127.0.0.1:{plugin_trust_postgres.port}/{DATABASE}",
        poolclass=NullPool,
    )
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    """
                    TRUNCATE
                      plugin_trust.consumer_conflicts,
                      plugin_trust.consumer_gaps,
                      plugin_trust.consumer_inbox,
                      plugin_trust.consumer_cursors,
                      plugin_trust.revocation_index_entries,
                      plugin_trust.revocation_set_memberships,
                      plugin_trust.revocation_indexes,
                      plugin_trust.revocation_sets,
                      plugin_trust.view_revisions,
                      plugin_trust.views,
                      plugin_trust.outbox,
                      plugin_trust.audit_records,
                      plugin_trust.events,
                      plugin_trust.revocations,
                      plugin_trust.anchor_identities,
                      plugin_trust.anchors,
                      plugin_trust.policies,
                      plugin_trust.request_receipts,
                      plugin_trust.scope_heads
                    RESTART IDENTITY CASCADE
                    """
                )
            )
            await connection.execute(
                text("UPDATE plugin_trust.registry_heads SET view_revision = 0 WHERE singleton")
            )
        yield
    finally:
        await engine.dispose()
