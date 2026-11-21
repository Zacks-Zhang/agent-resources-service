import subprocess
from collections.abc import Callable, Iterator

import pytest

Psql = Callable[..., subprocess.CompletedProcess[str]]


@pytest.fixture
def rls_table(psql: Psql) -> None:
    created = psql(
        """
        DROP TABLE IF EXISTS alpha.resources;
        CREATE TABLE alpha.resources (
            tenant_id text NOT NULL,
            caller_id text NOT NULL,
            resource_id text NOT NULL,
            payload text NOT NULL,
            PRIMARY KEY (tenant_id, caller_id, resource_id),
            CONSTRAINT nonempty_caller_identity CHECK (tenant_id <> '' AND caller_id <> '')
        );
        ALTER TABLE alpha.resources ENABLE ROW LEVEL SECURITY;
        ALTER TABLE alpha.resources FORCE ROW LEVEL SECURITY;
        CREATE POLICY caller_isolation ON alpha.resources
            USING (
                tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
                AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
                AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
            );
        GRANT SELECT, INSERT, UPDATE, DELETE ON alpha.resources TO alpha_app;
        """,
        user="alpha_migrator",
    )
    assert created.returncode == 0, created.stderr
    seeded = psql(
        """
        INSERT INTO alpha.resources (tenant_id, caller_id, resource_id, payload)
        VALUES
            ('tenant-1', 'caller-a', 'resource-shared', 'caller-a-secret'),
            ('tenant-1', 'caller-b', 'resource-shared', 'caller-b-secret'),
            ('tenant-2', 'caller-a', 'resource-shared', 'other-tenant-secret');
        """
    )
    assert seeded.returncode == 0, seeded.stderr


@pytest.fixture
def legacy_empty_identity_table(psql: Psql) -> Iterator[None]:
    created = psql(
        """
        DROP TABLE IF EXISTS alpha.legacy_empty_identity_resources;
        -- No non-empty CHECK here: this legacy table isolates the RLS policy with real rows.
        CREATE TABLE alpha.legacy_empty_identity_resources (
            tenant_id text NOT NULL,
            caller_id text NOT NULL,
            resource_id text NOT NULL,
            payload text NOT NULL,
            PRIMARY KEY (tenant_id, caller_id, resource_id)
        );
        ALTER TABLE alpha.legacy_empty_identity_resources ENABLE ROW LEVEL SECURITY;
        ALTER TABLE alpha.legacy_empty_identity_resources FORCE ROW LEVEL SECURITY;
        CREATE POLICY caller_isolation ON alpha.legacy_empty_identity_resources
            USING (
                tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
                AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
                AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
            );
        GRANT SELECT, UPDATE ON alpha.legacy_empty_identity_resources TO alpha_app;
        """,
        user="alpha_migrator",
    )
    assert created.returncode == 0, created.stderr
    seeded = psql(
        """
        INSERT INTO alpha.legacy_empty_identity_resources
        VALUES ('', '', 'legacy-empty', 'legacy-empty-secret');
        """
    )
    assert seeded.returncode == 0, seeded.stderr
    try:
        yield
    finally:
        dropped = psql("DROP TABLE IF EXISTS alpha.legacy_empty_identity_resources;")
        assert dropped.returncode == 0, dropped.stderr


def _context_sql(
    tenant: str | None, caller: str | None, statement: str
) -> tuple[str, dict[str, str]]:
    settings = []
    variables = {}
    if tenant is not None:
        settings.append("SELECT set_config('app.tenant_id', :'app_tenant_id', true);")
        variables["app_tenant_id"] = tenant
    if caller is not None:
        settings.append("SELECT set_config('app.caller_id', :'app_caller_id', true);")
        variables["app_caller_id"] = caller
    return "\n".join(["BEGIN;", *settings, statement]), variables


def _run_with_context(
    psql: Psql, tenant: str | None, caller: str | None, statement: str
) -> subprocess.CompletedProcess[str]:
    sql, variables = _context_sql(tenant, caller, statement)
    return psql(sql, user="alpha_app", variables=variables)


def test_application_role_and_table_enforce_rls(psql: Psql, rls_table: None) -> None:
    result = psql(
        """
        SELECT
            r.rolname,
            r.rolsuper,
            r.rolbypassrls,
            pg_has_role('alpha_app', 'alpha_migrator', 'MEMBER'),
            pg_get_userbyid(c.relowner),
            c.relrowsecurity,
            c.relforcerowsecurity,
            has_schema_privilege('alpha_app', 'beta', 'USAGE')
        FROM pg_roles r, pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE r.rolname = 'alpha_app'
          AND n.nspname = 'alpha'
          AND c.relname = 'resources';
        """
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ("alpha_app|f|f|f|alpha_migrator|t|t|f")


def test_caller_can_read_only_its_own_rows(psql: Psql, rls_table: None) -> None:
    own = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        "SELECT resource_id, payload FROM alpha.resources;",
    )
    cross = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        SELECT resource_id, payload FROM alpha.resources
        WHERE tenant_id = 'tenant-1' AND caller_id = 'caller-b';
        """,
    )

    assert own.returncode == 0, own.stderr
    assert "resource-shared|caller-a-secret" in own.stdout
    assert "caller-b-secret" not in own.stdout
    assert "other-tenant-secret" not in own.stdout
    assert cross.returncode == 0, cross.stderr
    assert cross.stdout.splitlines() == ["BEGIN", "tenant-1", "caller-a"]


def test_caller_can_insert_update_and_delete_its_own_rows(psql: Psql, rls_table: None) -> None:
    result = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        INSERT INTO alpha.resources (tenant_id, caller_id, resource_id, payload)
        VALUES ('tenant-1', 'caller-a', 'temporary', 'own-value');
        UPDATE alpha.resources SET payload = 'updated-own-value'
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-a'
          AND resource_id = 'resource-shared';
        DELETE FROM alpha.resources
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-a'
          AND resource_id = 'temporary';
        COMMIT;
        """,
    )

    assert result.returncode == 0, result.stderr
    assert "INSERT 0 1" in result.stdout
    assert "UPDATE 1" in result.stdout
    assert "DELETE 1" in result.stdout
    stored = psql(
        """
        SELECT payload FROM alpha.resources
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-a'
          AND resource_id = 'resource-shared';
        """
    )
    assert stored.stdout.strip() == "updated-own-value"


def test_cross_caller_insert_violates_with_check(psql: Psql, rls_table: None) -> None:
    result = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        INSERT INTO alpha.resources (tenant_id, caller_id, resource_id, payload)
        VALUES ('tenant-1', 'caller-b', 'injected', 'not-allowed');
        """,
    )

    assert result.returncode != 0
    assert "42501" in result.stderr
    unchanged = psql("SELECT count(*) FROM alpha.resources WHERE resource_id = 'injected';")
    assert unchanged.stdout.strip() == "0"


def test_cross_caller_update_is_empty_and_leaves_row_unchanged(psql: Psql, rls_table: None) -> None:
    result = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        UPDATE alpha.resources SET payload = 'overwritten'
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-b'
          AND resource_id = 'resource-shared'
        RETURNING resource_id;
        """,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == "UPDATE 0"
    unchanged = psql(
        """
        SELECT payload FROM alpha.resources
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-b'
          AND resource_id = 'resource-shared';
        """
    )
    assert unchanged.stdout.strip() == "caller-b-secret"


def test_cross_caller_delete_is_empty_and_leaves_row_unchanged(psql: Psql, rls_table: None) -> None:
    result = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        DELETE FROM alpha.resources
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-b'
          AND resource_id = 'resource-shared'
        RETURNING resource_id;
        """,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == "DELETE 0"
    unchanged = psql(
        """
        SELECT count(*) FROM alpha.resources
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-b'
          AND resource_id = 'resource-shared';
        """
    )
    assert unchanged.stdout.strip() == "1"


@pytest.mark.parametrize(
    ("tenant", "caller"),
    [(None, None), ("", ""), ("tenant-1", None), (None, "caller-a")],
    ids=["missing", "cleared", "tenant-only", "caller-only"],
)
def test_incomplete_context_is_fail_closed(
    psql: Psql,
    rls_table: None,
    tenant: str | None,
    caller: str | None,
) -> None:
    result = _run_with_context(
        psql,
        tenant,
        caller,
        "SELECT count(*) FROM alpha.resources;",
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == "0"
    write = _run_with_context(
        psql,
        tenant,
        caller,
        """
        INSERT INTO alpha.resources (tenant_id, caller_id, resource_id, payload)
        VALUES ('tenant-1', 'caller-a', 'missing-context-write', 'blocked');
        """,
    )
    assert write.returncode != 0
    assert "42501" in write.stderr
    unchanged = psql(
        "SELECT count(*) FROM alpha.resources WHERE resource_id = 'missing-context-write';"
    )
    assert unchanged.returncode == 0, unchanged.stderr
    assert unchanged.stdout.strip() == "0"


def test_empty_identity_insert_and_independent_check_fail_closed(
    psql: Psql, rls_table: None
) -> None:
    inserted = _run_with_context(
        psql,
        "",
        "",
        """
        INSERT INTO alpha.resources (tenant_id, caller_id, resource_id, payload)
        VALUES ('', '', 'empty-identity', 'empty-identity-secret');
        COMMIT;
        """,
    )
    remaining = psql(
        """
        SELECT count(*) FROM alpha.resources
        WHERE tenant_id = '' AND caller_id = '' AND resource_id = 'empty-identity';
        """
    )
    admin_insert = psql(
        """
        INSERT INTO alpha.resources (tenant_id, caller_id, resource_id, payload)
        VALUES ('', '', 'empty-identity-admin-check', 'admin-empty-secret');
        """
    )
    remaining_after_admin = psql(
        """
        SELECT count(*) FROM alpha.resources
        WHERE tenant_id = '' AND caller_id = '' AND resource_id IN (
            'empty-identity', 'empty-identity-admin-check'
        );
        """
    )
    cleanup = psql("DELETE FROM alpha.resources WHERE tenant_id = '' AND caller_id = '';")
    observed = (
        f"INSERT rc={inserted.returncode}, stdout={inserted.stdout!r}, stderr={inserted.stderr!r}\n"
        f"remaining={remaining.stdout!r}\n"
        f"admin INSERT rc={admin_insert.returncode}, stderr={admin_insert.stderr!r}\n"
        f"remaining after admin={remaining_after_admin.stdout!r}, cleanup={cleanup.stdout!r}"
    )

    assert inserted.returncode != 0, observed
    assert "42501" in inserted.stderr, observed
    assert remaining.stdout.strip() == "0", observed
    assert admin_insert.returncode != 0, observed
    assert "23514" in admin_insert.stderr, observed
    assert remaining_after_admin.stdout.strip() == "0", observed


def test_empty_identity_policy_hides_and_blocks_update_of_existing_row(
    psql: Psql, legacy_empty_identity_table: None
) -> None:
    selected = _run_with_context(
        psql,
        "",
        "",
        "SELECT count(*) FROM alpha.legacy_empty_identity_resources;",
    )
    updated = _run_with_context(
        psql,
        "",
        "",
        """
        UPDATE alpha.legacy_empty_identity_resources SET payload = 'legacy-empty-updated'
        WHERE tenant_id = '' AND caller_id = '' AND resource_id = 'legacy-empty'
        RETURNING resource_id;
        """,
    )
    stored = psql(
        """
        SELECT payload FROM alpha.legacy_empty_identity_resources
        WHERE tenant_id = '' AND caller_id = '' AND resource_id = 'legacy-empty';
        """
    )
    observed = (
        f"SELECT rc={selected.returncode}, stdout={selected.stdout!r}, stderr={selected.stderr!r}\n"
        f"UPDATE rc={updated.returncode}, stdout={updated.stdout!r}, stderr={updated.stderr!r}\n"
        f"stored={stored.stdout!r}"
    )

    assert selected.returncode == 0, observed
    assert selected.stdout.strip().splitlines()[-1] == "0", observed
    assert updated.returncode == 0, observed
    assert "UPDATE 0" in updated.stdout, observed
    assert stored.returncode == 0, observed
    assert stored.stdout.strip() == "legacy-empty-secret", observed


def test_update_cannot_move_visible_row_to_another_identity(psql: Psql, rls_table: None) -> None:
    result = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        UPDATE alpha.resources
        SET tenant_id = 'tenant-2', caller_id = 'caller-b', payload = 'identity-takeover'
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-a'
          AND resource_id = 'resource-shared'
        RETURNING resource_id;
        """,
    )

    assert result.returncode != 0
    assert "42501" in result.stderr
    unchanged = psql(
        """
        SELECT tenant_id, caller_id, payload FROM alpha.resources
        WHERE tenant_id = 'tenant-1'
          AND caller_id = 'caller-a'
          AND resource_id = 'resource-shared';
        """
    )
    assert unchanged.returncode == 0, unchanged.stderr
    assert unchanged.stdout.strip() == "tenant-1|caller-a|caller-a-secret"


def test_transaction_local_context_does_not_survive_commit(psql: Psql, rls_table: None) -> None:
    sql, variables = _context_sql(
        "tenant-1",
        "caller-a",
        """
        SELECT count(*) FROM alpha.resources;
        COMMIT;
        BEGIN;
        SELECT count(*) FROM alpha.resources;
        """,
    )
    result = psql(sql, user="alpha_app", variables=variables)

    assert result.returncode == 0, result.stderr
    counts = [line for line in result.stdout.splitlines() if line in {"0", "1"}]
    assert counts == ["1", "0"]


def test_alpha_application_role_cannot_join_beta_schema(psql: Psql, rls_table: None) -> None:
    beta_table = psql(
        """
        DROP TABLE IF EXISTS beta.private_resources;
        CREATE TABLE beta.private_resources (resource_id text PRIMARY KEY);
        INSERT INTO beta.private_resources VALUES ('beta-only');
        """,
        user="beta_migrator",
    )
    assert beta_table.returncode == 0, beta_table.stderr

    result = _run_with_context(
        psql,
        "tenant-1",
        "caller-a",
        """
        SELECT count(*)
        FROM alpha.resources AS a
        JOIN beta.private_resources AS b ON b.resource_id = a.resource_id;
        """,
    )

    assert result.returncode != 0
    assert "42501" in result.stderr
    assert "permission denied for schema beta" in result.stderr
