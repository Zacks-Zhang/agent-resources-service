from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .sql_validation import MigrationSqlError, validate_migration_sql

DOMAIN_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,62}")
REVISION_PATTERN = re.compile(r"[0-9]+")
MIGRATION_PATTERN = re.compile(
    r"(?P<revision>[0-9]+)_(?P<label>[A-Za-z0-9][A-Za-z0-9_-]*)"
    r"\.(?P<phase>expand|contract)\.sql"
)
HISTORY_TABLE = "_ars_migration_history"
NOOP_MARKER = "ARS_MIGRATION_NOOP"
APPLIED_MARKER = "ARS_MIGRATION_APPLIED"


class MigrationError(Exception):
    """A migration cannot be discovered or applied safely."""


@dataclass(frozen=True)
class Migration:
    revision: str
    phase: str
    path: Path
    checksum: str
    sql: str


def domain_argument(value: str) -> str:
    if DOMAIN_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("domain must match [a-z][a-z0-9_]{0,62}")
    return value


def canonical_revision(value: str) -> str:
    if REVISION_PATTERN.fullmatch(value) is None:
        raise ValueError("revision must contain ASCII digits only")
    try:
        return str(int(value))
    except ValueError as exc:
        raise ValueError("revision is too large") from exc


def revision_argument(value: str) -> str:
    try:
        return canonical_revision(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def migration_file_match(path: Path) -> re.Match[str] | None:
    match = MIGRATION_PATTERN.fullmatch(path.name)
    if match is None and path.suffix.lower() == ".sql":
        raise MigrationError(f"invalid migration file name: {path.name}")
    return match


def discover_migrations(directory: Path, phase: str) -> list[Migration]:
    if not directory.is_dir():
        raise MigrationError(f"migration directory does not exist: {directory}")

    migrations: list[Migration] = []
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        if not path.is_file():
            continue
        match = migration_file_match(path)
        if match is None or match["phase"] != phase:
            continue
        content = path.read_bytes()
        try:
            sql = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MigrationError(f"migration is not UTF-8: {path}") from exc
        try:
            validate_migration_sql(sql)
        except MigrationSqlError as exc:
            raise MigrationError(f"invalid migration {path}: {exc}") from exc
        migrations.append(
            Migration(
                revision=canonical_revision(match["revision"]),
                phase=phase,
                path=path,
                checksum=hashlib.sha256(content).hexdigest(),
                sql=sql,
            )
        )

    migrations.sort(key=lambda item: (int(item.revision), item.path.name))
    seen: dict[str, Path] = {}
    for migration in migrations:
        previous = seen.get(migration.revision)
        if previous is not None:
            raise MigrationError(
                f"duplicate {phase} revision {migration.revision}: "
                f"{previous.name} and {migration.path.name}"
            )
        seen[migration.revision] = migration.path
    if not migrations:
        raise MigrationError(f"no {phase} migration files found in {directory}")
    return migrations


def select_migrations(
    migrations: list[Migration], phase: str, revision: str | None
) -> list[Migration]:
    by_revision = {migration.revision: migration for migration in migrations}
    if phase == "contract":
        if revision is None:
            raise MigrationError("contract requires an explicit --revision")
        selected = by_revision.get(revision)
        if selected is None:
            raise MigrationError(f"contract revision {revision} was not found")
        return [selected]

    if revision is not None:
        if revision not in by_revision:
            raise MigrationError(f"expand revision {revision} was not found")
        return [item for item in migrations if int(item.revision) <= int(revision)]
    return migrations


def sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def render_script(
    domain: str, migration: Migration, expand_migration: Migration | None = None
) -> str:
    schema = f'"{domain}"'
    history = f"{schema}.{HISTORY_TABLE}"
    phase = sql_literal(migration.phase)
    revision = sql_literal(migration.revision)
    checksum = sql_literal(migration.checksum)
    file_name = sql_literal(migration.path.name)
    expand_applied = "TRUE"
    expand_checksum_matches = "TRUE"
    expand_name = ""
    if migration.phase == "contract":
        if expand_migration is None:
            raise MigrationError("contract requires its current expand migration file")
        expand_applied = (
            f"EXISTS (SELECT 1 FROM {history} WHERE phase = 'expand' AND revision = {revision})"
        )
        expand_checksum = sql_literal(expand_migration.checksum)
        expand_checksum_matches = (
            f"EXISTS (SELECT 1 FROM {history} "
            f"WHERE phase = 'expand' AND revision = {revision} "
            f"AND checksum = {expand_checksum})"
        )
        expand_name = expand_migration.path.name

    return f"""\\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended({sql_literal("ars-migration:" + domain)}, 0));
CREATE TABLE IF NOT EXISTS {history} (
    phase text NOT NULL CHECK (phase IN ('expand', 'contract')),
    revision text NOT NULL,
    checksum text NOT NULL,
    file_name text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (phase, revision)
);
SELECT
    EXISTS (
        SELECT 1 FROM {history} WHERE phase = {phase} AND revision = {revision}
    ) AS applied,
    EXISTS (
        SELECT 1 FROM {history}
        WHERE phase = {phase} AND revision = {revision} AND checksum <> {checksum}
    ) AS drifted,
    {expand_applied} AS expand_applied,
    {expand_checksum_matches} AS expand_checksum_matches
\\gset runner_
\\if :runner_drifted
DO $runner$
BEGIN
    RAISE EXCEPTION 'migration checksum drift for {migration.path.name}';
END
$runner$;
\\endif
\\if :runner_expand_applied
\\else
DO $runner$
BEGIN
    RAISE EXCEPTION
        'contract {migration.path.name} requires its expand revision to be applied first';
END
$runner$;
\\endif
\\if :runner_expand_checksum_matches
\\else
DO $runner$
BEGIN
    RAISE EXCEPTION 'expand checksum drift for {expand_name}';
END
$runner$;
\\endif
\\if :runner_applied
COMMIT;
\\echo {NOOP_MARKER}
\\quit
\\endif
-- Begin migration: {migration.path.name}
{migration.sql}
-- End migration: {migration.path.name}
INSERT INTO {history} (phase, revision, checksum, file_name)
VALUES ({phase}, {revision}, {checksum}, {file_name});
COMMIT;
SELECT EXISTS (
    SELECT 1 FROM {history}
    WHERE phase = {phase} AND revision = {revision} AND checksum = {checksum}
) AS committed
\\gset runner_
\\if :runner_committed
\\echo {APPLIED_MARKER}
\\endif
"""


def psql_command(prefix: Sequence[str], database_url: str) -> list[str]:
    return [
        *prefix,
        "--no-psqlrc",
        "--set=ON_ERROR_STOP=1",
        "--dbname",
        database_url,
    ]


def apply_migration(
    domain: str,
    migration: Migration,
    database_url: str,
    command_prefix: Sequence[str],
    expand_migration: Migration | None = None,
) -> bool:
    command = psql_command(command_prefix, database_url)
    try:
        result = subprocess.run(
            command,
            input=render_script(domain, migration, expand_migration),
            capture_output=True,
            encoding="utf-8",
            check=False,
            timeout=None,
        )
    except OSError as exc:
        raise MigrationError(f"cannot execute {command_prefix[0]!r}: {exc}") from exc

    if result.returncode != 0:
        detail = (result.stderr + result.stdout).strip()
        message = (
            f"{migration.phase} revision {migration.revision} "
            f"({migration.path.name}) failed with psql exit {result.returncode}"
        )
        if detail:
            message = f"{message}:\n{detail}"
        raise MigrationError(message)

    output_lines = result.stdout.splitlines()
    applied_markers = output_lines.count(APPLIED_MARKER)
    noop_markers = output_lines.count(NOOP_MARKER)
    if (applied_markers, noop_markers) == (1, 0):
        return True
    if (applied_markers, noop_markers) == (0, 1):
        return False
    detail = (result.stderr + result.stdout).strip()
    message = (
        f"{migration.phase} revision {migration.revision} "
        f"({migration.path.name}) did not produce exactly one committed history marker"
    )
    if detail:
        message = f"{message}:\n{detail}"
    raise MigrationError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m migrations._runner",
        description="Apply one domain's transactional PostgreSQL migrations.",
    )
    parser.add_argument("--domain", required=True, type=domain_argument)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--phase", required=True, choices=("expand", "contract"))
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--revision", type=revision_argument)
    parser.add_argument(
        "psql_command",
        nargs=argparse.REMAINDER,
        help="optional psql command prefix after --; defaults to psql",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.phase == "contract" and args.revision is None:
        parser.error("--phase contract requires --revision")

    command_prefix = list(args.psql_command)
    if command_prefix[:1] == ["--"]:
        command_prefix = command_prefix[1:]
    if not command_prefix:
        command_prefix = ["psql"]

    try:
        migrations = discover_migrations(args.directory, args.phase)
        selected = select_migrations(migrations, args.phase, args.revision)
        expand_migration = None
        if args.phase == "contract":
            expand_migrations = discover_migrations(args.directory, "expand")
            expand_migration = next(
                (item for item in expand_migrations if item.revision == args.revision),
                None,
            )
            if expand_migration is None:
                raise MigrationError(
                    f"contract revision {args.revision} has no corresponding expand file"
                )
        for migration in selected:
            applied = apply_migration(
                args.domain,
                migration,
                args.database_url,
                command_prefix,
                expand_migration,
            )
            state = "applied" if applied else "already applied"
            print(f"{args.domain}: {migration.phase} revision {migration.revision} {state}")
    except (MigrationError, OSError) as exc:
        print(f"migration error: {exc}", file=sys.stderr)
        return 1
    return 0
