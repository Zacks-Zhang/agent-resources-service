"""迁移静态门禁：命名、SQL 校验与 D01/D02 表边界。

真实 PostgreSQL 执行验证在交付证据中单独记录（见 outputs/d01-migration-check.txt）；
本文件保证迁移在仓库内始终可被既有 runner 发现并通过其 SQL 校验。
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DIRECTORY = ROOT / "migrations" / "skill"


def _run_runner(code: str) -> subprocess.CompletedProcess[str]:
    """在仓库根目录执行 runner 代码；migrations 包只在仓库根下可导入。"""

    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _migration_facts() -> dict[str, object]:
    result = _run_runner(
        "from pathlib import Path\n"
        "from migrations._runner.runner import discover_migrations\n"
        "migrations = discover_migrations(Path('migrations/skill'), 'expand')\n"
        "print(len(migrations))\n"
        "print(migrations[0].revision)\n"
        "print(migrations[0].path.name)\n"
        "print(migrations[0].sql)\n"
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.split("\n")
    return {
        "count": int(lines[0]),
        "revision": lines[1],
        "name": lines[2],
        "sql": "\n".join(lines[3:]),
    }


class TestMigrationDiscovery:
    def test_the_domain_has_exactly_one_expand_migration(self) -> None:
        facts = _migration_facts()

        assert facts["count"] == 1
        assert facts["revision"] == "1"

    def test_the_migration_file_name_follows_the_runner_naming_rule(self) -> None:
        facts = _migration_facts()
        names = [str(facts["name"])]

        assert len(names) == 1
        assert re.fullmatch(r"[0-9]+_[A-Za-z0-9][A-Za-z0-9_-]*\.expand\.sql", names[0])

    def test_the_migration_passes_the_runner_sql_validation(self) -> None:
        result = _run_runner(
            "from pathlib import Path\n"
            "from migrations._runner.runner import discover_migrations\n"
            "from migrations._runner.sql_validation import validate_migration_sql\n"
            "for migration in discover_migrations(Path('migrations/skill'), 'expand'):\n"
            "    validate_migration_sql(migration.sql)\n"
            "print('ok')\n"
        )

        assert result.returncode == 0, result.stderr
        assert "ok" in result.stdout

    def test_no_contract_phase_migration_is_shipped(self) -> None:
        assert list(DIRECTORY.glob("*.contract.sql")) == []


class TestMigrationScope:
    @pytest.fixture(scope="class")
    def sql(self) -> str:
        return str(_migration_facts()["sql"])

    def test_the_migration_creates_the_six_root_entity_tables(self, sql: str) -> None:
        for table in (
            "skill.skills",
            "skill.skill_sources",
            "skill.skill_versions",
            "skill.skill_files",
            "skill.skill_scans",
            "skill.skill_releases",
        ):
            assert f"CREATE TABLE {table} (" in sql

    def test_the_migration_creates_no_downstream_dependency_tables(self, sql: str) -> None:
        for forbidden in (
            "skill.skill_locks",
            "skill.skill_lock_nodes",
            "skill.skill_lock_edges",
            "skill.skill_bundles",
            "skill.skill_installations",
            "skill.skill_artifact_revocations",
            "skill.skill_dependencies",
            "skill.skill_dependency_sources",
        ):
            assert f"CREATE TABLE {forbidden} (" not in sql

    def test_no_table_carries_a_revoked_status_column(self, sql: str) -> None:
        assert not re.search(r"\brevoked\s+boolean", sql)
        assert not re.search(r"\bis_revoked\b", sql)

    def test_the_release_table_keeps_only_the_revocation_index_pointer(self, sql: str) -> None:
        assert "revocation_index_ref" in sql
        assert "revocation_index_digest" in sql
        assert "revocation_watermark" in sql

    def test_caller_scoped_tables_enable_forced_row_level_security(self, sql: str) -> None:
        for table in (
            "skill.skills",
            "skill.skill_sources",
            "skill.skill_versions",
            "skill.skill_files",
            "skill.skill_scans",
            "skill.skill_releases",
            "skill.skill_events",
            "skill.skill_root_artifact_grants",
        ):
            assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in sql
            assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in sql

    def test_the_release_state_machine_is_constrained_in_the_database(self, sql: str) -> None:
        assert "'draft', 'resolving', 'scanning', 'verified', 'published', 'deprecated'" in sql

    def test_verified_releases_require_complete_evidence(self, sql: str) -> None:
        assert "skill_releases_verified_evidence" in sql

    def test_the_artifact_catalogue_is_shared_but_grants_are_caller_scoped(self, sql: str) -> None:
        assert "CREATE TABLE skill.skill_root_artifacts (" in sql
        assert "CREATE TABLE skill.skill_root_artifact_grants (" in sql
        assert "GRANT SELECT ON skill.skill_root_artifacts TO skill_app;" in sql


def test_the_migration_directory_has_no_unexpected_files() -> None:
    names = sorted(path.name for path in DIRECTORY.iterdir() if path.is_file())

    assert len(names) == 1
    assert names[0].endswith(".expand.sql")


def test_an_invalid_migration_name_is_rejected_by_the_runner(tmp_path: Path) -> None:
    (tmp_path / "broken.expand.sql").write_text("SELECT 1;\n", encoding="utf-8")

    result = _run_runner(
        "from pathlib import Path\n"
        "from migrations._runner.runner import discover_migrations\n"
        "discover_migrations(Path(r'" + str(tmp_path) + "'), 'expand')\n"
    )

    assert result.returncode != 0
    assert "invalid migration file name" in result.stderr


def test_transaction_control_is_rejected_by_the_sql_validator() -> None:
    result = _run_runner(
        "from migrations._runner.sql_validation import validate_migration_sql\n"
        "validate_migration_sql('COMMIT;')\n"
    )

    assert result.returncode != 0
    assert "transaction control" in result.stderr
