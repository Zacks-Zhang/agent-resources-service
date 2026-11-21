import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

Psql = Callable[..., subprocess.CompletedProcess[str]]
Runner = Callable[..., subprocess.CompletedProcess[str]]
PROJECT_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean_migration_history(psql: Psql) -> None:
    result = psql(
        """
        DROP TABLE IF EXISTS alpha._ars_migration_history;
        DROP TABLE IF EXISTS beta._ars_migration_history;
        """
    )
    assert result.returncode == 0, result.stderr


@pytest.fixture
def run_migration(compose_project: str, compose_file: Path) -> Runner:
    def run(
        domain: str,
        directory: Path,
        phase: str,
        revision: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            "-m",
            "migrations._runner",
            "--domain",
            domain,
            "--directory",
            str(directory),
            "--phase",
            phase,
            "--database-url",
            (f"postgresql://{domain}_migrator:local-only-password@postgres:5432/ars_persistence"),
        ]
        if revision is not None:
            command.extend(["--revision", revision])
        command.extend(
            [
                "--",
                "docker",
                "compose",
                "--project-name",
                compose_project,
                "--file",
                str(compose_file),
                "exec",
                "-T",
                "postgres",
                "psql",
            ]
        )
        return subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    return run


def _write_migration(directory: Path, name: str, sql: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(sql, encoding="utf-8")


def _scalar(psql: Psql, sql: str) -> str:
    result = psql(sql)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_expand_backfill_and_explicit_contract(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    old_table = psql(
        """
        DROP TABLE IF EXISTS alpha.rollout_notes;
        CREATE TABLE alpha.rollout_notes (id integer PRIMARY KEY, old_value text);
        INSERT INTO alpha.rollout_notes VALUES (1, 'old-1');
        """,
        user="alpha_migrator",
    )
    assert old_table.returncode == 0, old_table.stderr
    _write_migration(
        tmp_path,
        "0001_add_new_value.expand.sql",
        """
        ALTER TABLE alpha.rollout_notes ADD COLUMN new_value text;
        UPDATE alpha.rollout_notes SET new_value = old_value;
        CREATE FUNCTION alpha.sync_rollout_notes() RETURNS trigger
        LANGUAGE plpgsql AS $function$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.old_value IS NULL THEN
                    NEW.old_value := NEW.new_value;
                ELSIF NEW.new_value IS NULL THEN
                    NEW.new_value := NEW.old_value;
                ELSIF NEW.old_value IS DISTINCT FROM NEW.new_value THEN
                    RAISE EXCEPTION 'old_value and new_value must match when both are set';
                END IF;
            ELSIF NEW.old_value IS DISTINCT FROM OLD.old_value
                AND NEW.new_value IS DISTINCT FROM OLD.new_value THEN
                IF NEW.old_value IS DISTINCT FROM NEW.new_value THEN
                    RAISE EXCEPTION 'old_value and new_value must match when both change';
                END IF;
            ELSIF NEW.old_value IS DISTINCT FROM OLD.old_value THEN
                NEW.new_value := NEW.old_value;
            ELSIF NEW.new_value IS DISTINCT FROM OLD.new_value THEN
                NEW.old_value := NEW.new_value;
            END IF;
            RETURN NEW;
        END;
        $function$;
        CREATE TRIGGER sync_rollout_notes
        BEFORE INSERT OR UPDATE ON alpha.rollout_notes
        FOR EACH ROW EXECUTE FUNCTION alpha.sync_rollout_notes();
        """,
    )
    _write_migration(
        tmp_path,
        "0001_add_new_value.contract.sql",
        """
        DROP TRIGGER sync_rollout_notes ON alpha.rollout_notes;
        DROP FUNCTION alpha.sync_rollout_notes();
        ALTER TABLE alpha.rollout_notes DROP COLUMN old_value;
        """,
    )

    expanded = run_migration("alpha", tmp_path, "expand")

    assert expanded.returncode == 0, expanded.stderr
    old_application = psql(
        """
        INSERT INTO alpha.rollout_notes (id, old_value) VALUES (2, 'old-2');
        UPDATE alpha.rollout_notes SET old_value = 'old-2-updated' WHERE id = 2;
        INSERT INTO alpha.rollout_notes (id, old_value) VALUES (4, 'old-4');
        UPDATE alpha.rollout_notes
        SET old_value = 'shared-4', new_value = 'shared-4' WHERE id = 4;
        SELECT id, old_value, new_value FROM alpha.rollout_notes WHERE id = 1;
        SELECT id, old_value, new_value FROM alpha.rollout_notes WHERE id = 2;
        SELECT id, old_value, new_value FROM alpha.rollout_notes WHERE id = 4;
        """,
        user="alpha_migrator",
    )
    assert old_application.returncode == 0, old_application.stderr
    assert "1|old-1|old-1" in old_application.stdout
    assert "2|old-2-updated|old-2-updated" in old_application.stdout
    assert "4|shared-4|shared-4" in old_application.stdout
    new_application = psql(
        """
        INSERT INTO alpha.rollout_notes (id, new_value) VALUES (3, 'new-3');
        UPDATE alpha.rollout_notes SET new_value = 'new-3-updated' WHERE id = 3;
        SELECT id, old_value, new_value FROM alpha.rollout_notes WHERE id = 3;
        """,
        user="alpha_migrator",
    )
    assert new_application.returncode == 0, new_application.stderr
    assert "3|new-3-updated|new-3-updated" in new_application.stdout
    conflicting_update = psql(
        """
        UPDATE alpha.rollout_notes
        SET old_value = 'conflict-old', new_value = 'conflict-new' WHERE id = 4;
        """,
        user="alpha_migrator",
    )
    assert conflicting_update.returncode != 0
    assert (
        _scalar(
            psql,
            "SELECT old_value, new_value FROM alpha.rollout_notes WHERE id = 4;",
        )
        == "shared-4|shared-4"
    )
    assert (
        _scalar(
            psql,
            "SELECT count(*) FROM alpha._ars_migration_history WHERE phase = 'contract';",
        )
        == "0"
    )
    contracted = run_migration("alpha", tmp_path, "contract", "0001")

    assert contracted.returncode == 0, contracted.stderr
    assert (
        _scalar(
            psql,
            """
        SELECT count(*) FROM information_schema.columns
        WHERE table_schema = 'alpha'
          AND table_name = 'rollout_notes'
          AND column_name = 'old_value';
        """,
        )
        == "0"
    )
    assert (
        _scalar(
            psql,
            """
        SELECT
            to_regprocedure('alpha.sync_rollout_notes()') IS NULL,
            count(*) = 0
        FROM pg_trigger
        WHERE tgname = 'sync_rollout_notes' AND NOT tgisinternal;
        """,
        )
        == "t|t"
    )
    preserved_updates = psql(
        "SELECT id, new_value FROM alpha.rollout_notes WHERE id IN (2, 3, 4) ORDER BY id;"
    )
    assert preserved_updates.returncode == 0, preserved_updates.stderr
    assert preserved_updates.stdout.strip().splitlines() == [
        "2|old-2-updated",
        "3|new-3-updated",
        "4|shared-4",
    ]
    after_contract = psql(
        """
        INSERT INTO alpha.rollout_notes (id, new_value) VALUES (5, 'new-5');
        UPDATE alpha.rollout_notes SET new_value = 'new-3-after-contract' WHERE id = 3;
        SELECT id, new_value FROM alpha.rollout_notes WHERE id = 3;
        SELECT id, new_value FROM alpha.rollout_notes WHERE id = 5;
        """,
        user="alpha_migrator",
    )
    assert after_contract.returncode == 0, after_contract.stderr
    assert "3|new-3-after-contract" in after_contract.stdout
    assert "5|new-5" in after_contract.stdout


def test_applied_migration_is_noop(psql: Psql, run_migration: Runner, tmp_path: Path) -> None:
    _write_migration(
        tmp_path,
        "0001_once.expand.sql",
        "CREATE TABLE alpha.noop_evidence (id integer PRIMARY KEY);",
    )
    first = run_migration("alpha", tmp_path, "expand")
    second = run_migration("alpha", tmp_path, "expand")

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    assert "alpha: expand revision 1 already applied" in second.stdout
    assert _scalar(psql, "SELECT count(*) FROM alpha._ars_migration_history;") == "1"


def test_checksum_drift_is_rejected(run_migration: Runner, tmp_path: Path) -> None:
    name = "0001_drift.expand.sql"
    original = "CREATE TABLE alpha.drift_evidence (id integer PRIMARY KEY);"
    _write_migration(tmp_path, name, original)
    applied = run_migration("alpha", tmp_path, "expand")
    assert applied.returncode == 0, applied.stderr
    _write_migration(tmp_path, name, f"{original}\n-- changed after apply\n")

    drifted = run_migration("alpha", tmp_path, "expand")

    assert drifted.returncode == 1
    assert "migration checksum drift for 0001_drift.expand.sql" in drifted.stderr


def test_contract_rejects_expand_checksum_drift(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    seeded = psql(
        """
        CREATE TABLE alpha.contract_checksum (
            id integer PRIMARY KEY,
            old_value text NOT NULL
        );
        INSERT INTO alpha.contract_checksum VALUES (1, 'keep-me');
        """,
        user="alpha_migrator",
    )
    assert seeded.returncode == 0, seeded.stderr
    expand_name = "0001_expand_checksum.expand.sql"
    expand_sql = """
    ALTER TABLE alpha.contract_checksum ADD COLUMN new_value text;
    UPDATE alpha.contract_checksum SET new_value = old_value;
    """
    _write_migration(tmp_path, expand_name, expand_sql)
    _write_migration(
        tmp_path,
        "0001_expand_checksum.contract.sql",
        "ALTER TABLE alpha.contract_checksum DROP COLUMN old_value;",
    )
    expanded = run_migration("alpha", tmp_path, "expand")
    assert expanded.returncode == 0, expanded.stderr
    _write_migration(tmp_path, expand_name, f"{expand_sql}\n-- changed after expand\n")

    contracted = run_migration("alpha", tmp_path, "contract", "0001")

    remaining_old_columns = _scalar(
        psql,
        """
        SELECT count(*) FROM information_schema.columns
        WHERE table_schema = 'alpha'
          AND table_name = 'contract_checksum'
          AND column_name = 'old_value';
        """,
    )
    assert contracted.returncode != 0 and remaining_old_columns == "1", (
        f"returncode={contracted.returncode}, "
        f"remaining_old_columns={remaining_old_columns}, stderr={contracted.stderr}"
    )
    assert "expand" in contracted.stderr
    assert "checksum" in contracted.stderr
    assert (
        _scalar(
            psql,
            "SELECT count(*) FROM alpha._ars_migration_history WHERE phase = 'contract';",
        )
        == "0"
    )


def test_misnamed_sql_fails_closed_and_preserves_other_phase_discovery(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    _write_migration(
        tmp_path,
        "0001_valid.expand.sql",
        "CREATE TABLE alpha.misnamed_valid (id integer PRIMARY KEY);",
    )
    misspelled = tmp_path / "0002_needed.expnd.sql"
    _write_migration(
        tmp_path,
        misspelled.name,
        "CREATE TABLE alpha.misnamed_target (id integer PRIMARY KEY);",
    )
    _write_migration(
        tmp_path,
        "0002_needed.contract.sql",
        "DROP TABLE alpha.misnamed_target;",
    )

    result = run_migration("alpha", tmp_path, "expand")

    created_tables = _scalar(
        psql,
        """
        SELECT
            to_regclass('alpha.misnamed_valid') IS NOT NULL,
            to_regclass('alpha.misnamed_target') IS NOT NULL;
        """,
    )
    assert result.returncode != 0 and created_tables == "f|f", (
        f"returncode={result.returncode}, created_tables={created_tables}, stderr={result.stderr}"
    )
    assert "0002_needed.expnd.sql" in result.stderr
    assert "0002_needed.contract.sql" not in result.stderr
    assert _scalar(psql, "SELECT to_regclass('alpha._ars_migration_history') IS NULL;") == "t"

    # Repair only the spelling; the existing legal contract must remain discoverable.
    misspelled.rename(tmp_path / "0002_needed.expand.sql")
    expanded = run_migration("alpha", tmp_path, "expand")
    assert expanded.returncode == 0, expanded.stderr
    contracted = run_migration("alpha", tmp_path, "contract", "0002")
    assert contracted.returncode == 0, contracted.stderr
    assert _scalar(psql, "SELECT to_regclass('alpha.misnamed_target') IS NULL;") == "t"
    assert _scalar(psql, "SELECT to_regclass('alpha.misnamed_valid') IS NOT NULL;") == "t"


@pytest.mark.parametrize(
    "migration_sql",
    [
        "\\quit\n",
        "\\set ON_ERROR_STOP off\nSELECT 1/0;\n",
        "SELECT 1; \\echo ARS_MIGRATION_APPLIED\n",
        "SELECT 1; \\quit\n",
    ],
    ids=["quit", "disable-error-stop", "inline-echo-marker", "inline-quit"],
)
def test_psql_control_commands_cannot_bypass_transaction(
    psql: Psql,
    run_migration: Runner,
    tmp_path: Path,
    migration_sql: str,
) -> None:
    _write_migration(tmp_path, "0001_control.expand.sql", migration_sql)

    result = run_migration("alpha", tmp_path, "expand")

    assert result.returncode != 0
    assert "alpha: expand revision 1 applied" not in result.stdout
    assert _scalar(psql, "SELECT to_regclass('alpha._ars_migration_history') IS NULL;") == "t"


def test_nonstandard_strings_cannot_hide_transaction_control(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    try:
        altered = psql("ALTER ROLE alpha_migrator SET standard_conforming_strings = off;")
        assert altered.returncode == 0, altered.stderr
        _write_migration(
            tmp_path,
            "0001_nonstandard_strings.expand.sql",
            """
            SELECT '\\'; SELECT '; COMMIT;
            CREATE TABLE alpha.review_partial_nonstandard(id int);
            COMMIT;
            SELECT 1/0;
            """,
        )

        result = run_migration("alpha", tmp_path, "expand")

        assert result.returncode != 0
        assert "alpha: expand revision 1 applied" not in result.stdout
        assert (
            _scalar(
                psql,
                """
                SELECT
                    to_regclass('alpha.review_partial_nonstandard') IS NULL,
                    to_regclass('alpha._ars_migration_history') IS NULL;
                """,
            )
            == "t|t"
        )
    finally:
        reset = psql("ALTER ROLE alpha_migrator RESET standard_conforming_strings;")
        assert reset.returncode == 0, reset.stderr


def test_migration_cannot_commit_before_failure(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    _write_migration(
        tmp_path,
        "0001_early_commit.expand.sql",
        "COMMIT; CREATE TABLE alpha.review_partial(id int); SELECT 1/0;",
    )

    result = run_migration("alpha", tmp_path, "expand")

    assert result.returncode != 0
    assert "applied" not in result.stdout
    assert (
        _scalar(
            psql,
            """
        SELECT
            to_regclass('alpha.review_partial') IS NULL,
            to_regclass('alpha._ars_migration_history') IS NULL;
        """,
        )
        == "t|t"
    )


def test_duplicate_revision_in_one_domain_is_rejected(
    run_migration: Runner, tmp_path: Path
) -> None:
    _write_migration(tmp_path, "0001_first.expand.sql", "SELECT 1;")
    _write_migration(tmp_path, "01_second.expand.sql", "SELECT 2;")

    result = run_migration("alpha", tmp_path, "expand")

    assert result.returncode == 1
    assert "duplicate expand revision 1" in result.stderr


def test_contract_requires_applied_expand(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    table = psql(
        "CREATE TABLE alpha.contract_pending (id integer PRIMARY KEY);",
        user="alpha_migrator",
    )
    assert table.returncode == 0, table.stderr
    _write_migration(tmp_path, "0001_pending.expand.sql", "SELECT 1;")
    _write_migration(
        tmp_path,
        "0001_pending.contract.sql",
        "DROP TABLE alpha.contract_pending;",
    )

    result = run_migration("alpha", tmp_path, "contract", "0001")

    assert result.returncode == 1
    assert "requires its expand revision to be applied first" in result.stderr
    assert _scalar(psql, "SELECT to_regclass('alpha.contract_pending') IS NOT NULL;") == "t"


def test_ddl_failure_rolls_back_whole_migration(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    target = psql(
        "CREATE TABLE alpha.atomic_target (id integer PRIMARY KEY);",
        user="alpha_migrator",
    )
    assert target.returncode == 0, target.stderr
    _write_migration(
        tmp_path,
        "0001_atomic.expand.sql",
        """
        CREATE TABLE alpha.atomic_business (id integer PRIMARY KEY);
        ALTER TABLE alpha.atomic_target ADD COLUMN added_value text;
        DROP TABLE alpha.missing_table;
        """,
    )

    result = run_migration("alpha", tmp_path, "expand")

    assert result.returncode == 1
    assert (
        _scalar(
            psql,
            """
        SELECT
            to_regclass('alpha.atomic_business') IS NULL,
            to_regclass('alpha._ars_migration_history') IS NULL,
            EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'alpha'
                  AND table_name = 'atomic_target'
                  AND column_name = 'added_value'
            );
        """,
        )
        == "t|t|f"
    )


def test_history_insert_failure_rolls_back_business_ddl(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    seed_directory = tmp_path / "seed"
    _write_migration(
        seed_directory,
        "0000_seed.expand.sql",
        "SELECT 1;",
    )
    seeded = run_migration("alpha", seed_directory, "expand")
    assert seeded.returncode == 0, seeded.stderr
    failure_directory = tmp_path / "failure"
    _write_migration(
        failure_directory,
        "0001_history_failure.expand.sql",
        """
        CREATE TABLE alpha.history_business (id integer PRIMARY KEY);
        DROP TABLE alpha._ars_migration_history;
        """,
    )

    result = run_migration("alpha", failure_directory, "expand")

    assert result.returncode == 1
    assert "_ars_migration_history" in result.stderr
    assert (
        _scalar(
            psql,
            """
        SELECT
            to_regclass('alpha._ars_migration_history') IS NOT NULL,
            to_regclass('alpha.history_business') IS NULL;
        """,
        )
        == "t|t"
    )
    assert _scalar(psql, "SELECT count(*) FROM alpha._ars_migration_history;") == "1"
    assert (
        _scalar(
            psql,
            "SELECT file_name FROM alpha._ars_migration_history WHERE revision = '0';",
        )
        == "0000_seed.expand.sql"
    )


def test_concurrent_runners_apply_revision_once(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    _write_migration(
        tmp_path,
        "0001_concurrent.expand.sql",
        """
        CREATE TABLE alpha.concurrent_business (id integer PRIMARY KEY);
        SELECT pg_sleep(0.5);
        INSERT INTO alpha.concurrent_business VALUES (1);
        """,
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(run_migration, "alpha", tmp_path, "expand") for _ in range(2)]
        results = [future.result() for future in futures]

    assert all(result.returncode == 0 for result in results), [result.stderr for result in results]
    states = ["already applied" in result.stdout for result in results]
    assert states.count(True) == 1
    assert _scalar(psql, "SELECT count(*) FROM alpha._ars_migration_history;") == "1"
    assert _scalar(psql, "SELECT count(*) FROM alpha.concurrent_business;") == "1"


def test_domains_have_independent_revision_chains(
    psql: Psql, run_migration: Runner, tmp_path: Path
) -> None:
    alpha_directory = tmp_path / "alpha"
    beta_directory = tmp_path / "beta"
    _write_migration(
        alpha_directory,
        "0001_alpha.expand.sql",
        "CREATE TABLE alpha.domain_revision (id integer PRIMARY KEY);",
    )
    _write_migration(
        beta_directory,
        "0001_beta.expand.sql",
        "CREATE TABLE beta.domain_revision (id integer PRIMARY KEY);",
    )

    alpha = run_migration("alpha", alpha_directory, "expand")

    assert alpha.returncode == 0, alpha.stderr
    assert (
        _scalar(
            psql,
            """
        SELECT
            (SELECT count(*) FROM alpha._ars_migration_history) = 1,
            to_regclass('beta._ars_migration_history') IS NULL;
        """,
        )
        == "t|t"
    )

    beta = run_migration("beta", beta_directory, "expand")

    assert beta.returncode == 0, beta.stderr
    assert (
        _scalar(
            psql,
            """
        SELECT
            (SELECT count(*) FROM alpha._ars_migration_history) = 1,
            (SELECT count(*) FROM beta._ars_migration_history) = 1;
        """,
        )
        == "t|t"
    )
