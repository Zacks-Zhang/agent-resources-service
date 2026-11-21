import subprocess
from collections.abc import Callable

import pytest

Psql = Callable[..., subprocess.CompletedProcess[str]]

PARENT_VALUES = {
    "tenant_id": "tenant-1",
    "caller_id": "caller-a",
    "workspace_id": "workspace-1",
    "binding_id": "binding-1",
    "binding_digest": "binding-digest-1",
    "owner_digest": "owner-digest-1",
}


@pytest.fixture
def composite_fk_tables(psql: Psql) -> None:
    result = psql(
        """
        DROP TABLE IF EXISTS alpha.fk_children;
        DROP TABLE IF EXISTS alpha.fk_parents;
        CREATE TABLE alpha.fk_parents (
            tenant_id text NOT NULL,
            caller_id text NOT NULL,
            workspace_id text NOT NULL,
            binding_id text NOT NULL,
            binding_digest text NOT NULL,
            owner_digest text NOT NULL,
            PRIMARY KEY (tenant_id, caller_id, workspace_id, binding_id),
            UNIQUE (
                tenant_id,
                caller_id,
                workspace_id,
                binding_id,
                binding_digest,
                owner_digest
            )
        );
        CREATE TABLE alpha.fk_children (
            tenant_id text NOT NULL,
            caller_id text NOT NULL,
            workspace_id text NOT NULL,
            binding_id text NOT NULL,
            binding_digest text NOT NULL,
            owner_digest text NOT NULL,
            child_id text NOT NULL,
            PRIMARY KEY (tenant_id, caller_id, workspace_id, binding_id, child_id),
            FOREIGN KEY (
                tenant_id,
                caller_id,
                workspace_id,
                binding_id,
                binding_digest,
                owner_digest
            ) REFERENCES alpha.fk_parents (
                tenant_id,
                caller_id,
                workspace_id,
                binding_id,
                binding_digest,
                owner_digest
            )
        );
        INSERT INTO alpha.fk_parents VALUES (
            'tenant-1',
            'caller-a',
            'workspace-1',
            'binding-1',
            'binding-digest-1',
            'owner-digest-1'
        );
        GRANT INSERT ON alpha.fk_children TO alpha_app;
        """,
        user="alpha_migrator",
    )
    assert result.returncode == 0, result.stderr


def _insert_child(values: dict[str, str]) -> str:
    columns = ", ".join(values)
    literals = ", ".join(f"'{value}'" for value in values.values())
    return f"INSERT INTO alpha.fk_children ({columns}, child_id) VALUES ({literals}, 'child-1');"


def test_composite_foreign_key_accepts_exact_context(psql: Psql, composite_fk_tables: None) -> None:
    result = psql(_insert_child(PARENT_VALUES), user="alpha_app")

    assert result.returncode == 0, result.stderr
    assert "INSERT 0 1" in result.stdout


@pytest.mark.parametrize(
    ("column", "tampered_value"),
    [
        ("tenant_id", "tenant-2"),
        ("caller_id", "caller-b"),
        ("workspace_id", "workspace-2"),
        ("binding_id", "binding-2"),
        ("binding_digest", "binding-digest-2"),
        ("owner_digest", "owner-digest-2"),
    ],
)
def test_composite_foreign_key_rejects_every_context_mismatch(
    psql: Psql,
    composite_fk_tables: None,
    column: str,
    tampered_value: str,
) -> None:
    values = PARENT_VALUES | {column: tampered_value}

    result = psql(_insert_child(values), user="alpha_app")

    assert result.returncode != 0
    assert "23503" in result.stderr
    assert 'violates foreign key constraint "fk_children_' in result.stderr
    count = psql("SELECT count(*) FROM alpha.fk_children;", user="alpha_migrator")
    assert count.stdout.strip() == "0"
