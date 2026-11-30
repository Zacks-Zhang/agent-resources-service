from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncGenerator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

LOCAL_PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
ROLES = ("plugin_trust_migrator", "plugin_trust_app", "plugin_trust_admin")


class FakeSigner:
    def sign_view(self, payload: dict[str, Any]) -> str:
        assert payload["view_revision"] > 0
        return "header.payload.signature"


class FakeVerifier:
    def __init__(self, *, valid: bool = True) -> None:
        self.valid = valid
        self.view_calls = 0

    def verify_registry_view(self, payload: dict[str, Any], signature: str) -> bool:
        self.view_calls += 1
        return (
            self.valid and payload["view_revision"] > 0 and signature == "header.payload.signature"
        )

    def verify_policy(self, policy: dict[str, Any], signer_anchor_id: str, signature: str) -> bool:
        return (
            self.valid
            and signer_anchor_id == policy["signer_anchor_id"]
            and signature == policy["policy_signature"]
        )


def _compose(
    project: str,
    compose_file: Path,
    *arguments: str,
    timeout: int = 30,
    input_text: str | None = None,
):
    return subprocess.run(
        ["docker", "compose", "--project-name", project, "--file", str(compose_file), *arguments],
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
        await connection.execute("CREATE SCHEMA plugin_trust AUTHORIZATION plugin_trust_migrator")
        await connection.execute(
            "GRANT CONNECT ON DATABASE ars_persistence TO "
            "plugin_trust_migrator, plugin_trust_app, plugin_trust_admin"
        )
    finally:
        await connection.close()


def _published_port(project: str, compose_file: Path) -> int:
    result = _compose(project, compose_file, "port", "postgres", "5432")
    if result.returncode != 0:
        raise RuntimeError(_failure("Unable to discover PostgreSQL port", result))
    return int(result.stdout.strip().splitlines()[-1].rsplit(":", 1)[1])


def _run_migration(project: str, compose_file: Path, repository: Path):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "migrations._runner",
            "--domain",
            "plugin_trust",
            "--directory",
            str(repository / "migrations" / "plugin_trust"),
            "--phase",
            "expand",
            "--database-url",
            f"postgresql://plugin_trust_migrator:{LOCAL_PASSWORD}@postgres:5432/{DATABASE}",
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
        raise RuntimeError(_failure("Unable to migrate plugin_trust", result))
    return result


@dataclass
class PluginTrustPostgres:
    project: str
    compose_file: Path
    port: int
    admin_factory: async_sessionmaker[AsyncSession]
    app_factory: async_sessionmaker[AsyncSession]
    engines: list[Any] = field(default_factory=list)

    def url(self, user: str) -> str:
        return f"postgresql+asyncpg://{user}:{LOCAL_PASSWORD}@127.0.0.1:{self.port}/{DATABASE}"

    async def stop(self) -> None:
        for engine in self.engines:
            await engine.dispose()
        result = _compose(self.project, self.compose_file, "down", "--volumes", timeout=60)
        if result.returncode != 0:
            raise RuntimeError(_failure("Unable to remove plugin-trust PostgreSQL", result))


async def start_plugin_trust_postgres() -> PluginTrustPostgres:
    repository = Path(__file__).resolve().parents[3]
    compose_file = repository / "deploy" / "compose" / "compose.yml"
    project = f"ars-f07-{os.getpid()}-{uuid.uuid4().hex}"
    placeholder = PluginTrustPostgres(
        project, compose_file, 0, async_sessionmaker(), async_sessionmaker()
    )
    try:
        started = _compose(project, compose_file, "up", "--detach", "postgres", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure("Unable to start PostgreSQL", started))
        port = _published_port(project, compose_file)
        await _wait_for_postgres(project, compose_file, port)
        await _bootstrap(port)
        _run_migration(project, compose_file, repository)
        admin_engine = create_async_engine(
            f"postgresql+asyncpg://plugin_trust_admin:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}",
            poolclass=NullPool,
        )
        app_engine = create_async_engine(
            f"postgresql+asyncpg://plugin_trust_app:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}",
            poolclass=NullPool,
        )
        return PluginTrustPostgres(
            project,
            compose_file,
            port,
            async_sessionmaker(admin_engine, expire_on_commit=False),
            async_sessionmaker(app_engine, expire_on_commit=False),
            [admin_engine, app_engine],
        )
    except Exception:
        await placeholder.stop()
        raise


@asynccontextmanager
async def caller_transaction(
    factory: async_sessionmaker[AsyncSession], tenant_id: str, caller_id: str
) -> AsyncGenerator[AsyncSession]:
    async with factory() as session, session.begin():
        await session.execute(
            text("SELECT set_config('app.tenant_id', :value, true)"), {"value": tenant_id}
        )
        await session.execute(
            text("SELECT set_config('app.caller_id', :value, true)"), {"value": caller_id}
        )
        yield session


@pytest.fixture(scope="session")
def plugin_trust_postgres() -> Iterator[PluginTrustPostgres]:
    runtime = asyncio.run(start_plugin_trust_postgres())
    try:
        yield runtime
    finally:
        asyncio.run(runtime.stop())
