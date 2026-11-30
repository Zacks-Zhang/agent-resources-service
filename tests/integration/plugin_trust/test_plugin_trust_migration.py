from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from integration.plugin_trust.runtime import _run_migration, caller_transaction
from sqlalchemy import text


@pytest.mark.asyncio
async def test_postgres16_migration_noop_roles_and_forced_rls(plugin_trust_postgres) -> None:
    repository = Path(__file__).resolve().parents[3]
    no_op = await asyncio.to_thread(
        _run_migration,
        plugin_trust_postgres.project,
        plugin_trust_postgres.compose_file,
        repository,
    )
    assert no_op.returncode == 0
    assert "expand revision 1 already applied" in no_op.stdout

    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        result = (
            await session.execute(
                text(
                    """
                    SELECT
                      current_setting('server_version_num')::int / 10000,
                      has_table_privilege('plugin_trust_app', 'plugin_trust.policies', 'SELECT'),
                      has_table_privilege('plugin_trust_app', 'plugin_trust.policies', 'INSERT'),
                      has_table_privilege('plugin_trust_admin', 'plugin_trust.policies', 'INSERT'),
                      has_table_privilege('plugin_trust_admin', 'plugin_trust.policies', 'DELETE'),
                      bool_and(c.relrowsecurity), bool_and(c.relforcerowsecurity)
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'plugin_trust'
                      AND c.relkind = 'r'
                      AND c.relname IN (
                        'policies', 'anchors', 'revocations', 'events', 'audit_records',
                        'view_revisions', 'revocation_sets', 'revocation_indexes',
                        'revocation_set_memberships', 'revocation_index_entries'
                      )
                    """
                )
            )
        ).one()
        assert result == (16, True, False, True, False, True, True)

        membership_privileges = (
            await session.execute(
                text(
                    """
                    SELECT
                      has_table_privilege(
                        'plugin_trust_app',
                        'plugin_trust.revocation_set_memberships',
                        'SELECT'
                      ),
                      has_table_privilege(
                        'plugin_trust_app',
                        'plugin_trust.revocation_set_memberships',
                        'INSERT'
                      ),
                      has_table_privilege(
                        'plugin_trust_admin',
                        'plugin_trust.revocation_set_memberships',
                        'SELECT'
                      ),
                      has_table_privilege(
                        'plugin_trust_admin',
                        'plugin_trust.revocation_set_memberships',
                        'INSERT'
                      ),
                      has_table_privilege(
                        'plugin_trust_admin',
                        'plugin_trust.revocation_set_memberships',
                        'DELETE'
                      )
                    """
                )
            )
        ).one()
        assert membership_privileges == (True, False, True, True, False)

        roles = (
            await session.execute(
                text(
                    """
                    SELECT rolname, rolsuper, rolbypassrls,
                      pg_has_role(rolname, 'plugin_trust_migrator', 'MEMBER')
                    FROM pg_roles
                    WHERE rolname IN ('plugin_trust_app', 'plugin_trust_admin')
                    ORDER BY rolname
                    """
                )
            )
        ).all()
        assert roles == [
            ("plugin_trust_admin", False, False, False),
            ("plugin_trust_app", False, False, False),
        ]
