from __future__ import annotations

from dataclasses import replace

import pytest
from integration.kernel.kernel_steps import aggregate_for, event_draft
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.events import EventLogRepository


@pytest.mark.asyncio
async def test_independent_migrations_force_rls_and_least_privilege(kernel_postgres) -> None:
    engine = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            for domain in ("kernel_tasks", "kernel_events", "kernel_audit"):
                history = await connection.execute(
                    text(
                        f"SELECT phase, revision FROM {domain}._ars_migration_history "
                        "ORDER BY phase, revision"
                    )
                )
                assert history.all() == [("expand", "1")]
            unprotected = await connection.execute(
                text(
                    """
                    SELECT n.nspname, c.relname FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname IN ('kernel_tasks', 'kernel_events', 'kernel_audit')
                      AND c.relkind = 'r' AND c.relname <> '_ars_migration_history'
                      AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
                    """
                )
            )
            assert unprotected.all() == []
            role = await connection.execute(
                text(
                    """
                    SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole,
                        pg_has_role('kernel_app', 'kernel_tasks_migrator', 'MEMBER'),
                        pg_has_role('kernel_app', 'kernel_events_migrator', 'MEMBER'),
                        pg_has_role('kernel_app', 'kernel_audit_migrator', 'MEMBER')
                    FROM pg_roles WHERE rolname = 'kernel_app'
                    """
                )
            )
            assert role.one() == (False, False, False, False, False, False, False)
    finally:
        await engine.dispose()

    application = create_async_engine(kernel_postgres.application_url, poolclass=NullPool)
    try:
        async with application.connect() as connection:
            tasks = await connection.execute(text("SELECT count(*) FROM kernel_tasks.tasks"))
            events = await connection.execute(
                text("SELECT count(*) FROM kernel_events.domain_events")
            )
            audits = await connection.execute(
                text("SELECT count(*) FROM kernel_audit.audit_records")
            )
            assert tasks.scalar_one() == 0
            assert events.scalar_one() == 0
            assert audits.scalar_one() == 0
        with pytest.raises(DBAPIError) as history_error:
            async with application.begin() as connection:
                await connection.execute(
                    text("SELECT count(*) FROM kernel_tasks._ars_migration_history")
                )
        assert getattr(history_error.value.orig, "pgcode", None) == "42501"
        async with application.begin() as connection:
            await connection.execute(text("SELECT set_config('app.tenant_id', 'tenant-rls', true)"))
            await connection.execute(text("SELECT set_config('app.caller_id', 'caller-rls', true)"))
    finally:
        await application.dispose()

    application = create_async_engine(kernel_postgres.application_url, poolclass=NullPool)
    try:
        with pytest.raises(DBAPIError) as write_error:
            async with application.begin() as connection:
                await connection.execute(
                    text("SELECT set_config('app.tenant_id', 'tenant-rls', true)")
                )
                await connection.execute(
                    text("SELECT set_config('app.caller_id', 'caller-rls', true)")
                )
                await connection.execute(text("DELETE FROM kernel_audit.audit_records"))
        assert getattr(write_error.value.orig, "pgcode", None) == "42501"
    finally:
        await application.dispose()


@pytest.mark.asyncio
async def test_rls_blocks_cross_caller_read_write_and_empty_context(
    session_factory, caller_scope
) -> None:
    aggregate = aggregate_for(caller_scope, "shared-aggregate-name")
    async with caller_transaction(session_factory, caller_scope) as session:
        await EventLogRepository(session).append(event_draft(aggregate, "caller-private-event"))
        head = await EventLogRepository(session).head(aggregate)
        assert head is not None
        assert head[0] == 1

    other = CallerScope(caller_scope.tenant_id, "caller-other")
    async with caller_transaction(session_factory, other) as session:
        assert await EventLogRepository(session).head(aggregate) is None
        assert await EventLogRepository(session).replay(aggregate) == []

    with pytest.raises(DBAPIError) as cross_write:
        async with caller_transaction(session_factory, other) as session:
            await EventLogRepository(session).append(event_draft(aggregate, "injected-event"))
    assert getattr(cross_write.value.orig, "pgcode", None) == "42501"

    async with session_factory() as session, session.begin():
        assert await EventLogRepository(session).head(aggregate) is None
        invisible = await session.execute(text("SELECT count(*) FROM kernel_events.domain_events"))
        assert invisible.scalar_one() == 0

    async with caller_transaction(session_factory, caller_scope) as session:
        head = await EventLogRepository(session).head(replace(aggregate, aggregate_id="missing"))
        assert head is None
        retained = await EventLogRepository(session).head(aggregate)
        assert retained is not None
        assert retained[0] == 1
