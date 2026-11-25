from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import asyncpg
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

LOCAL_PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
DOMAINS = ("kernel_tasks", "kernel_events", "kernel_audit")


@dataclass(frozen=True)
class CallerScope:
    tenant_id: str
    caller_id: str


@dataclass(frozen=True)
class KernelPostgres:
    project: str
    compose_file: Path
    port: int

    @property
    def application_url(self) -> str:
        return self._url("kernel_app", sqlalchemy=True)

    @property
    def administrator_url(self) -> str:
        return self._url("ars_admin", sqlalchemy=True)

    def _url(self, user: str, *, sqlalchemy: bool = False) -> str:
        scheme = "postgresql+asyncpg" if sqlalchemy else "postgresql"
        return f"{scheme}://{user}:{LOCAL_PASSWORD}@127.0.0.1:{self.port}/{DATABASE}"

    def stop(self) -> None:
        result = _compose(self.project, self.compose_file, "down", "--volumes", timeout=60)
        if result.returncode != 0:
            raise RuntimeError(_failure("Unable to remove F05 PostgreSQL", result))


@asynccontextmanager
async def caller_transaction(
    factory: async_sessionmaker[AsyncSession], scope: CallerScope
) -> AsyncGenerator[AsyncSession]:
    async with factory() as session, session.begin():
        await session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": scope.tenant_id},
        )
        await session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": scope.caller_id},
        )
        yield session


def _compose(
    project: str,
    compose_file: Path,
    *arguments: str,
    timeout: int = 30,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "docker",
            "compose",
            "--project-name",
            project,
            "--file",
            str(compose_file),
            *arguments,
        ],
        capture_output=True,
        input=input_text,
        text=True,
        timeout=timeout,
        check=False,
    )


def _failure(action: str, result: subprocess.CompletedProcess[str]) -> str:
    return f"{action}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"


async def _wait_for_postgres(project: str, compose_file: Path, port: int) -> None:
    deadline = time.monotonic() + 60
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            connection = await asyncpg.connect(
                user="ars_admin",
                password=LOCAL_PASSWORD,
                database=DATABASE,
                host="127.0.0.1",
                port=port,
                timeout=2,
            )
            await connection.close()
            return
        except (OSError, asyncpg.PostgresError) as error:
            last_error = error
            await asyncio.sleep(0.25)
    result = _compose(project, compose_file, "logs", "postgres")
    raise RuntimeError(f"PostgreSQL readiness failed: {last_error}\n{_failure('logs', result)}")


async def _bootstrap(port: int) -> None:
    connection = await asyncpg.connect(
        user="ars_admin",
        password=LOCAL_PASSWORD,
        database=DATABASE,
        host="127.0.0.1",
        port=port,
    )
    try:
        for domain in DOMAINS:
            await connection.execute(
                f"CREATE ROLE {domain}_migrator LOGIN PASSWORD '{LOCAL_PASSWORD}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
            )
            await connection.execute(f"CREATE SCHEMA {domain} AUTHORIZATION {domain}_migrator")
        await connection.execute(
            "CREATE ROLE kernel_app LOGIN PASSWORD 'local-only-password' "
            "NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        await connection.execute(
            "GRANT CONNECT ON DATABASE ars_persistence TO kernel_app, "
            "kernel_tasks_migrator, kernel_events_migrator, kernel_audit_migrator"
        )
        memberships = await connection.fetchrow(
            "SELECT pg_has_role('kernel_app', 'kernel_tasks_migrator', 'MEMBER'), "
            "pg_has_role('kernel_app', 'kernel_events_migrator', 'MEMBER'), "
            "pg_has_role('kernel_app', 'kernel_audit_migrator', 'MEMBER')"
        )
        if any(memberships):
            raise RuntimeError("kernel_app must not inherit any migrator role")
    finally:
        await connection.close()


def _published_port(project: str, compose_file: Path) -> int:
    result = _compose(project, compose_file, "port", "postgres", "5432")
    if result.returncode != 0:
        raise RuntimeError(_failure("Unable to discover PostgreSQL port", result))
    address = result.stdout.strip().splitlines()[-1]
    return int(address.rsplit(":", maxsplit=1)[1])


def _run_migrations(project: str, compose_file: Path, repository: Path) -> None:
    for domain in DOMAINS:
        directory = repository / "migrations" / "kernel" / domain.removeprefix("kernel_")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "migrations._runner",
                "--domain",
                domain,
                "--directory",
                str(directory),
                "--phase",
                "expand",
                "--database-url",
                f"postgresql://{domain}_migrator:{LOCAL_PASSWORD}@postgres:5432/{DATABASE}",
                "--",
                "docker",
                "compose",
                "--project-name",
                project,
                "--file",
                str(compose_file),
                "exec",
                "-T",
                "postgres",
                "psql",
            ],
            cwd=repository,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(_failure(f"Unable to migrate {domain}", result))


def start_kernel_postgres(test_run: str) -> KernelPostgres:
    repository = Path(__file__).resolve().parents[3]
    compose_file = repository / "deploy" / "compose" / "compose.yml"
    project = f"ars-f05-{test_run}-{os.getpid()}-{uuid.uuid4().hex}"
    runtime = KernelPostgres(project=project, compose_file=compose_file, port=0)
    try:
        started = _compose(project, compose_file, "up", "--detach", "postgres", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure("Unable to start F05 PostgreSQL", started))
        port = _published_port(project, compose_file)
        runtime = KernelPostgres(project=project, compose_file=compose_file, port=port)
        asyncio.run(_wait_for_postgres(project, compose_file, port))
        asyncio.run(_bootstrap(port))
        _run_migrations(project, compose_file, repository)
        return runtime
    except Exception:
        runtime.stop()
        raise
