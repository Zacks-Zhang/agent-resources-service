from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from unittest import SkipTest
from urllib.parse import urlsplit

import asyncpg
import pytest
import pytest_asyncio
from integration.kernel.runtime import (
    DATABASE,
    LOCAL_PASSWORD,
    KernelPostgres,
    start_kernel_postgres,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool


@dataclass(frozen=True)
class QuotaRuntime:
    administrator_url: str
    application_url: str
    port: int
    project: str | None = None
    compose_file: Path | None = None

    def stop(self) -> None:
        if self.project is not None and self.compose_file is not None:
            KernelPostgres(self.project, self.compose_file, self.port).stop()


def _quota_url(runtime: KernelPostgres, user: str) -> str:
    return f"postgresql+asyncpg://{user}:{LOCAL_PASSWORD}@127.0.0.1:{runtime.port}/{DATABASE}"


async def _bootstrap_quota(
    administrator_url: str,
    migrator_url: str,
    repository: Path,
    command_prefix: list[str],
) -> None:
    parsed = urlsplit(administrator_url.replace("postgresql+asyncpg://", "postgresql://"))
    database = parsed.path.removeprefix("/")
    connection = await asyncpg.connect(
        user=parsed.username,
        password=parsed.password,
        database=database,
        host=parsed.hostname,
        port=parsed.port,
    )
    try:
        for role, options in (
            (
                "kernel_quota_migrator",
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION",
            ),
            (
                "kernel_quota_app",
                "NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION",
            ),
        ):
            exists = await connection.fetchval(
                "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)",
                role,
            )
            if not exists:
                await connection.execute(
                    f"CREATE ROLE {role} LOGIN PASSWORD '{LOCAL_PASSWORD}' {options}"
                )
        await connection.execute(
            f"GRANT CONNECT ON DATABASE {database} TO kernel_quota_migrator, kernel_quota_app"
        )
        await connection.execute(
            "CREATE SCHEMA IF NOT EXISTS kernel_quota AUTHORIZATION kernel_quota_migrator"
        )
        await connection.execute("REVOKE ALL ON SCHEMA kernel_quota FROM PUBLIC")
    finally:
        await connection.close()

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "migrations._runner",
            "--domain",
            "kernel_quota",
            "--directory",
            str(repository / "migrations" / "kernel" / "quota"),
            "--phase",
            "expand",
            "--database-url",
            migrator_url,
            "--",
            *command_prefix,
        ],
        cwd=repository,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"quota migration failed\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def _local_runtime(administrator_url: str, repository: Path) -> QuotaRuntime:
    parsed = urlsplit(administrator_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    database = parsed.path.removeprefix("/")
    migrator_url = f"postgresql://kernel_quota_migrator:{LOCAL_PASSWORD}@{host}:{port}/{database}"
    application_url = (
        f"postgresql+asyncpg://kernel_quota_app:{LOCAL_PASSWORD}@{host}:{port}/{database}"
    )
    psql = shutil.which("psql")
    if psql is None:
        raise SkipTest("psql is unavailable for the configured PostgreSQL test database")
    asyncio.run(_bootstrap_quota(administrator_url, migrator_url, repository, [psql]))
    sqlalchemy_administrator_url = administrator_url.replace(
        "postgresql://", "postgresql+asyncpg://", 1
    )
    return QuotaRuntime(sqlalchemy_administrator_url, application_url, port)


def _docker_runtime(repository: Path) -> QuotaRuntime:
    try:
        probe = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SkipTest(f"Docker/PostgreSQL integration unavailable: {error}") from error
    if probe.returncode != 0:
        raise SkipTest(f"Docker/PostgreSQL integration unavailable: {probe.stderr.strip()}")
    runtime = start_kernel_postgres("runtime-protection")
    migrator_url = f"postgresql://kernel_quota_migrator:{LOCAL_PASSWORD}@postgres:5432/{DATABASE}"
    prefix = [
        "docker",
        "compose",
        "--project-name",
        runtime.project,
        "--file",
        str(runtime.compose_file),
        "exec",
        "-T",
        "postgres",
        "psql",
    ]
    asyncio.run(_bootstrap_quota(runtime.administrator_url, migrator_url, repository, prefix))
    return QuotaRuntime(
        runtime.administrator_url,
        _quota_url(runtime, "kernel_quota_app"),
        runtime.port,
        runtime.project,
        runtime.compose_file,
    )


@pytest.fixture(scope="session")
def quota_postgres() -> Iterator[QuotaRuntime]:
    repository = Path(__file__).resolve().parents[3]
    local_url = os.environ.get("ARS_RUNTIME_POSTGRES_URL")
    runtime = (
        _local_runtime(local_url, repository)
        if local_url is not None
        else _docker_runtime(repository)
    )
    try:
        yield runtime
    finally:
        runtime.stop()


@pytest_asyncio.fixture
async def quota_factory(
    quota_postgres: QuotaRuntime,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(quota_postgres.application_url, poolclass=NullPool)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def quota_admin_factory(
    quota_postgres: QuotaRuntime,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(quota_postgres.administrator_url, poolclass=NullPool)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
