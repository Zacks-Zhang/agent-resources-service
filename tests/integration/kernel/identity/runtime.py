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
DOMAIN = "identity"


@dataclass(frozen=True)
class IdentityScope:
    tenant_id: str
    caller_id: str


@dataclass(frozen=True)
class IdentityPostgres:
    project: str
    compose_file: Path
    port: int

    @property
    def application_url(self) -> str:
        return self._url("identity_app", sqlalchemy=True)

    @property
    def migrator_url(self) -> str:
        return self._url("identity_migrator", sqlalchemy=True)

    @property
    def administrator_url(self) -> str:
        return self._url("ars_admin", sqlalchemy=True)

    def _url(self, user: str, *, sqlalchemy: bool = False) -> str:
        scheme = "postgresql+asyncpg" if sqlalchemy else "postgresql"
        return f"{scheme}://{user}:{LOCAL_PASSWORD}@127.0.0.1:{self.port}/{DATABASE}"

    def apply_migrations(self) -> subprocess.CompletedProcess[str]:
        repository = Path(__file__).resolve().parents[4]
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "migrations._runner",
                "--domain",
                DOMAIN,
                "--directory",
                str(repository / "migrations" / "identity"),
                "--phase",
                "expand",
                "--database-url",
                f"postgresql://identity_migrator:{LOCAL_PASSWORD}@postgres:5432/{DATABASE}",
                "--",
                "docker",
                "compose",
                "--project-name",
                self.project,
                "--file",
                str(self.compose_file),
                "exec",
                "-T",
                "postgres",
                "psql",
            ],
            cwd=repository,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def stop(self) -> None:
        result = _compose(self.project, self.compose_file, "down", "--volumes", timeout=90)
        if result.returncode != 0:
            raise RuntimeError(_failure("Unable to remove identity PostgreSQL", result))


@asynccontextmanager
async def identity_transaction(
    factory: async_sessionmaker[AsyncSession], scope: IdentityScope
) -> AsyncGenerator[AsyncSession]:
    async with factory() as session, session.begin():
        await set_identity_scope(session, scope)
        yield session


async def set_identity_scope(session: AsyncSession, scope: IdentityScope) -> None:
    await session.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": scope.tenant_id},
    )
    await session.execute(
        text("SELECT set_config('app.caller_id', :caller_id, true)"),
        {"caller_id": scope.caller_id},
    )


def _compose(
    project: str,
    compose_file: Path,
    *arguments: str,
    timeout: int = 30,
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
        await connection.execute(
            "CREATE ROLE identity_migrator LOGIN PASSWORD 'local-only-password' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        await connection.execute("CREATE SCHEMA identity AUTHORIZATION identity_migrator")
        await connection.execute(
            "CREATE ROLE identity_app LOGIN PASSWORD 'local-only-password' "
            "NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        await connection.execute(
            f"GRANT CONNECT ON DATABASE {DATABASE} TO identity_app, identity_migrator"
        )
        inherits_migrator = await connection.fetchval(
            "SELECT pg_has_role('identity_app', 'identity_migrator', 'MEMBER')"
        )
        if inherits_migrator:
            raise RuntimeError("identity_app must not inherit identity_migrator")
    finally:
        await connection.close()


def _published_port(project: str, compose_file: Path) -> int:
    result = _compose(project, compose_file, "port", "postgres", "5432")
    if result.returncode != 0:
        raise RuntimeError(_failure("Unable to discover PostgreSQL port", result))
    address = result.stdout.strip().splitlines()[-1]
    return int(address.rsplit(":", maxsplit=1)[1])


def start_identity_postgres(test_run: str) -> IdentityPostgres:
    repository = Path(__file__).resolve().parents[4]
    compose_file = repository / "deploy" / "compose" / "compose.yml"
    project = f"ars-f06-{test_run}-{os.getpid()}-{uuid.uuid4().hex}"
    runtime = IdentityPostgres(project=project, compose_file=compose_file, port=0)
    try:
        started = _compose(project, compose_file, "up", "--detach", "postgres", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure("Unable to start identity PostgreSQL", started))
        port = _published_port(project, compose_file)
        runtime = IdentityPostgres(project=project, compose_file=compose_file, port=port)
        asyncio.run(_wait_for_postgres(project, compose_file, port))
        asyncio.run(_bootstrap(port))
        applied = runtime.apply_migrations()
        if applied.returncode != 0:
            raise RuntimeError(_failure("Unable to migrate identity", applied))
        return runtime
    except Exception:
        runtime.stop()
        raise
