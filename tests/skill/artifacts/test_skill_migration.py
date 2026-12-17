"""迁移静态门禁：命名、SQL 校验与 D01/D02 表边界。

真实 PostgreSQL 执行验证在交付证据中单独记录（见 outputs/d01-migration-check.txt）；
本文件保证迁移在仓库内始终可被既有 runner 发现并通过其 SQL 校验。
"""

from __future__ import annotations

import json
import re
import shutil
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


def _migrations() -> list[dict[str, str]]:
    result = _run_runner(
        "import json\n"
        "from pathlib import Path\n"
        "from migrations._runner.runner import discover_migrations\n"
        "migrations = discover_migrations(Path('migrations/skill'), 'expand')\n"
        "print(json.dumps([\n"
        "    {'revision': item.revision, 'name': item.path.name, 'sql': item.sql}\n"
        "    for item in migrations\n"
        "]))\n"
    )
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    assert isinstance(parsed, list)
    return parsed


def _revision_one() -> dict[str, str]:
    matches = [item for item in _migrations() if item["revision"] == "1"]
    assert len(matches) == 1
    return matches[0]


class TestMigrationDiscovery:
    def test_the_domain_requires_revision_one_but_allows_followup_migrations(self) -> None:
        migrations = _migrations()

        assert [item["revision"] for item in migrations] == sorted(
            (item["revision"] for item in migrations), key=int
        )
        assert "1" in {item["revision"] for item in migrations}

    def test_the_migration_file_name_follows_the_runner_naming_rule(self) -> None:
        names = [item["name"] for item in _migrations()]

        assert "001_skill_root_artifacts.expand.sql" in names
        for name in names:
            assert re.fullmatch(r"[0-9]+_[A-Za-z0-9][A-Za-z0-9_-]*\.expand\.sql", name)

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
        return _revision_one()["sql"]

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
        for column in (
            "dependency_closure_ref",
            "dependency_closure_digest",
            "scan_report_ref",
            "scan_report_digest",
            "signature_provenance_ref",
            "signature_provenance_digest",
        ):
            assert column in sql

    def test_verified_scan_reference_is_bound_to_version_digest_and_passed_verdict(
        self, sql: str
    ) -> None:
        assert "CREATE FUNCTION skill.validate_release_scan_report()" in sql
        assert "scan_version_id <> NEW.version_id" in sql
        assert "scan_content_digest <> version_content_digest" in sql
        assert "scan_verdict <> 'passed'" in sql
        assert "CREATE TRIGGER skill_releases_scan_report_guard" in sql

    def test_release_version_ownership_is_bound_by_a_composite_foreign_key(self, sql: str) -> None:
        assert "skill_versions_identity UNIQUE (tenant_id, caller_id, skill_id, version_id)" in sql
        assert "FOREIGN KEY (tenant_id, caller_id, skill_id, version_id)" in sql
        assert "REFERENCES skill.skill_versions (tenant_id, caller_id, skill_id, version_id)" in sql

    def test_the_artifact_catalogue_is_shared_but_grants_are_caller_scoped(self, sql: str) -> None:
        assert "CREATE TABLE skill.skill_root_artifacts (" in sql
        assert "CREATE TABLE skill.skill_root_artifact_grants (" in sql
        assert "GRANT SELECT ON skill.skill_root_artifacts TO skill_app;" in sql
        assert "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA skill" not in sql

    def test_versions_files_and_scans_are_append_only_for_the_runtime_role(self, sql: str) -> None:
        for table in ("skill_versions", "skill_files", "skill_scans"):
            assert f"GRANT SELECT, INSERT ON skill.{table} TO skill_app;" in sql
            assert f"GRANT SELECT, INSERT, UPDATE, DELETE ON skill.{table} TO skill_app;" not in sql


def test_the_migration_directory_has_no_unexpected_files() -> None:
    names = sorted(path.name for path in DIRECTORY.iterdir() if path.is_file())

    assert "001_skill_root_artifacts.expand.sql" in names
    assert all(
        re.fullmatch(r"[0-9]+_[A-Za-z0-9][A-Za-z0-9_-]*\.expand\.sql", name) for name in names
    )


def test_discovery_accepts_a_followup_002_expand_migration(tmp_path: Path) -> None:
    shutil.copy2(
        DIRECTORY / "001_skill_root_artifacts.expand.sql",
        tmp_path / "001_skill_root_artifacts.expand.sql",
    )
    (tmp_path / "002_dependency_closure.expand.sql").write_text("SELECT 1;\n", encoding="utf-8")

    result = _run_runner(
        "from pathlib import Path\n"
        "from migrations._runner.runner import discover_migrations\n"
        "print(','.join(item.revision for item in "
        f"discover_migrations(Path({str(tmp_path)!r}), 'expand')))\n"
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "1,2"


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
