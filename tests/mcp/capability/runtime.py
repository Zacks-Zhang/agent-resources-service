"""Real PostgreSQL harness for the MCP capability control plane tests."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import asyncpg
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.mcp.domain.scope import CallerScope

LOCAL_PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
ROLES = ("mcp_migrator", "mcp_app")
SCHEMA = "mcp"


@dataclass
class McpPostgres:
    project: str
    compose_file: Path
    port: int
    admin_factory: async_sessionmaker[AsyncSession]
    app_factory: async_sessionmaker[AsyncSession]
    admin_engine: Any
    app_engine: Any
    engines: list[Any] = field(default_factory=list)

    def url(self, user: str) -> str:
        return f"postgresql+asyncpg://{user}:{LOCAL_PASSWORD}@127.0.0.1:{self.port}/{DATABASE}"

    async def stop(self) -> None:
        for engine in self.engines:
            await engine.dispose()
        result = _compose(self.project, self.compose_file, "down", "--volumes", timeout=60)
        if result.returncode != 0:
            raise RuntimeError(_failure("Unable to remove MCP PostgreSQL", result))


@asynccontextmanager
async def caller_transaction(
    factory: async_sessionmaker[AsyncSession], scope: CallerScope
) -> AsyncGenerator[AsyncSession]:
    """Open a transaction with the RLS caller identity applied."""
    async with factory() as session, session.begin():
        await session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": scope.tenant_id},
        )
        await session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": scope.caller_id},
        )
        await session.execute(
            text("SELECT set_config('app.workspace_id', :workspace_id, true)"),
            {"workspace_id": scope.workspace_id},
        )
        yield session


async def truncate_mcp(engine: Any) -> None:
    """Remove every MCP control plane row between tests, whatever the table set is."""
    async with engine.begin() as connection:
        rows = await connection.execute(
            text("SELECT tablename FROM pg_tables WHERE schemaname = :schema"),
            {"schema": SCHEMA},
        )
        tables = sorted(str(row[0]) for row in rows if str(row[0]) != "_ars_migration_history")
        if tables:
            qualified = ", ".join(f"{SCHEMA}.{table}" for table in tables)
            await connection.execute(text(f"TRUNCATE {qualified} RESTART IDENTITY CASCADE"))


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
    logs = _compose(project, compose_file, "logs", "postgres")
    raise RuntimeError(f"PostgreSQL readiness failed: {last_error}\n{_failure('logs', logs)}")


async def _bootstrap(port: int) -> None:
    connection = await asyncpg.connect(
        user="ars_admin",
        password=LOCAL_PASSWORD,
        database=DATABASE,
        host="127.0.0.1",
        port=port,
    )
    try:
        for role in ROLES:
            await connection.execute(
                f"CREATE ROLE {role} LOGIN PASSWORD '{LOCAL_PASSWORD}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
            )
        await connection.execute(f"CREATE SCHEMA {SCHEMA} AUTHORIZATION mcp_migrator")
        await connection.execute(f"GRANT CONNECT ON DATABASE {DATABASE} TO mcp_migrator, mcp_app")
    finally:
        await connection.close()


def _published_port(project: str, compose_file: Path) -> int:
    result = _compose(project, compose_file, "port", "postgres", "5432")
    if result.returncode != 0:
        raise RuntimeError(_failure("Unable to discover PostgreSQL port", result))
    return int(result.stdout.strip().splitlines()[-1].rsplit(":", 1)[1])


def _run_migration(
    project: str, compose_file: Path, repository: Path
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "migrations._runner",
            "--domain",
            SCHEMA,
            "--directory",
            str(repository / "migrations" / SCHEMA),
            "--phase",
            "expand",
            "--database-url",
            f"postgresql://mcp_migrator:{LOCAL_PASSWORD}@postgres:5432/{DATABASE}",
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
        raise RuntimeError(_failure("Unable to migrate MCP control plane", result))
    return result


async def start_mcp_postgres() -> McpPostgres:
    repository = Path(__file__).resolve().parents[3]
    compose_file = repository / "deploy" / "compose" / "compose.yml"
    project = f"ars-g01-{os.getpid()}-{uuid.uuid4().hex}"
    try:
        started = _compose(project, compose_file, "up", "--detach", "postgres", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure("Unable to start PostgreSQL", started))
        port = _published_port(project, compose_file)
        await _wait_for_postgres(project, compose_file, port)
        await _bootstrap(port)
        _run_migration(project, compose_file, repository)
        admin_engine = create_async_engine(
            f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}",
            poolclass=NullPool,
        )
        app_engine = create_async_engine(
            f"postgresql+asyncpg://mcp_app:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}",
            poolclass=NullPool,
        )
        return McpPostgres(
            project=project,
            compose_file=compose_file,
            port=port,
            admin_factory=async_sessionmaker(admin_engine, expire_on_commit=False),
            app_factory=async_sessionmaker(app_engine, expire_on_commit=False),
            admin_engine=admin_engine,
            app_engine=app_engine,
            engines=[admin_engine, app_engine],
        )
    except BaseException:
        _compose(project, compose_file, "down", "--volumes", timeout=60)
        raise
