"""Real PostgreSQL harness for the APPWIRE composition bootstrap tests."""

from __future__ import annotations

import asyncio
import shlex
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import asyncpg

from ars.settings import AppSettings, DatabaseSettings

LOCAL_PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
DOMAINS = ("identity", "memory", "mcp")
REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = REPOSITORY_ROOT / "deploy" / "compose" / "compose.yml"
MIGRATIONS_ROOT = REPOSITORY_ROOT / "migrations"
HMAC_KEY = b"appwire-s2-hmac-key-0123456789abcdefgh"


def runtime_url(user: str, port: int) -> str:
    return f"postgresql+asyncpg://{user}:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}"


@dataclass(frozen=True)
class AppwirePostgres:
    project: str
    port: int
    psql_bin: Path

    def migration_url(self, domain: str, *, password: str = LOCAL_PASSWORD) -> str:
        return f"postgresql://{domain}_migrator:{password}@postgres:5432/{DATABASE}"

    def settings(self, **overrides: Any) -> AppSettings:
        port = self.port
        base = AppSettings(
            caller_scope_hmac_key=HMAC_KEY,
            identity_database_url=runtime_url("identity_app", port),
            memory_database_url=runtime_url("memory_app", port),
            mcp_database_url=runtime_url("mcp_app", port),
            identity_migration_database_url=self.migration_url("identity"),
            memory_migration_database_url=self.migration_url("memory"),
            mcp_migration_database_url=self.migration_url("mcp"),
            database=DatabaseSettings(2, 1, 5.0, 60),
            migrations_root=MIGRATIONS_ROOT,
            psql_bin=str(self.psql_bin),
            readiness_timeout_seconds=2.0,
        )
        return replace(base, **overrides) if overrides else base

    def stop(self) -> None:
        result = _compose(self.project, "down", "--volumes", timeout=60)
        shutil.rmtree(self.psql_bin.parent, ignore_errors=True)
        if result.returncode != 0:
            raise RuntimeError(_failure("Unable to remove APPWIRE PostgreSQL", result))


def fetch_migration_history(port: int, domain: str) -> list[tuple[str, str, str]]:
    async def fetch() -> list[tuple[str, str, str]]:
        connection = await _admin_connection(port)
        try:
            rows = await connection.fetch(
                f"SELECT phase, revision, checksum FROM {domain}._ars_migration_history "
                "ORDER BY phase, revision"
            )
            return [(str(row["phase"]), str(row["revision"]), str(row["checksum"])) for row in rows]
        finally:
            await connection.close()

    return asyncio.run(fetch())


def start_appwire_postgres() -> AppwirePostgres:
    project = f"ars-appwire-s2-{uuid.uuid4().hex}"
    try:
        started = _compose(project, "up", "--detach", "postgres", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure("Unable to start APPWIRE PostgreSQL", started))
        port_result = _compose(project, "port", "postgres", "5432")
        if port_result.returncode != 0:
            raise RuntimeError(_failure("Unable to discover PostgreSQL port", port_result))
        port = int(port_result.stdout.strip().splitlines()[-1].rsplit(":", maxsplit=1)[1])
        asyncio.run(_wait_for_postgres(project, port))
        asyncio.run(_bootstrap(port))
        return AppwirePostgres(project=project, port=port, psql_bin=_write_psql_wrapper(project))
    except BaseException:
        _compose(project, "down", "--volumes", timeout=60)
        raise


async def _admin_connection(port: int, *, timeout: float = 60) -> Any:
    return await asyncpg.connect(
        user="ars_admin",
        password=LOCAL_PASSWORD,
        database=DATABASE,
        host="127.0.0.1",
        port=port,
        timeout=timeout,
    )


def _write_psql_wrapper(project: str) -> Path:
    script = Path(tempfile.mkdtemp(prefix="ars-appwire-s2-psql-")) / "psql"
    script.write_text(
        "#!/bin/sh\n"
        f"exec docker compose --project-name {shlex.quote(project)} "
        f'--file {shlex.quote(str(COMPOSE_FILE))} exec -T postgres psql "$@"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _compose(project: str, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    command = ["docker", "compose", "--project-name", project, "--file", str(COMPOSE_FILE)]
    command.extend(args)
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)


def _failure(action: str, result: subprocess.CompletedProcess[str]) -> str:
    return f"{action}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"


async def _wait_for_postgres(project: str, port: int) -> None:
    for _ in range(240):
        try:
            connection = await _admin_connection(port, timeout=2)
            await connection.close()
            return
        except (OSError, asyncpg.PostgresError):
            await asyncio.sleep(0.25)
    logs = _compose(project, "logs", "postgres")
    raise RuntimeError(f"PostgreSQL readiness failed\n{_failure('logs', logs)}")


async def _bootstrap(port: int) -> None:
    connection = await _admin_connection(port)
    try:
        for domain in DOMAINS:
            for suffix, extra in (("migrator", ""), ("app", "NOINHERIT ")):
                await connection.execute(
                    f"CREATE ROLE {domain}_{suffix} LOGIN PASSWORD '{LOCAL_PASSWORD}' "
                    f"{extra}NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
                )
            await connection.execute(f"CREATE SCHEMA {domain} AUTHORIZATION {domain}_migrator")
        await connection.execute(
            "GRANT CONNECT ON DATABASE ars_persistence TO "
            + ", ".join(f"{domain}_migrator, {domain}_app" for domain in DOMAINS)
        )
    finally:
        await connection.close()
