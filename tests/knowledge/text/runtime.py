"""D03 知识文本测试的真实运行时：PostgreSQL + MinIO（docker compose），独立角色与 RLS schema。"""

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
import httpx
from integration.persistence.s3 import S3Client
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from ars.domains.knowledge.domain import CallerScope

LOCAL_PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
ROLES = ("knowledge_migrator", "knowledge_app")
SCHEMA = "knowledge"
MIGRATOR = "knowledge_migrator"
APP_ROLE = "knowledge_app"
S3_ACCESS_KEY = "ars_minio"
POSTGRES_PORT = 5432
MINIO_PORT = 9000
READY_TIMEOUT_SECONDS = 60


@dataclass
class KnowledgePostgres:
    """一次 pytest 会话共享的 PostgreSQL/MinIO 句柄；bucket 名等于 compose 项目名。"""

    project: str
    compose_file: Path
    postgres_port: int
    s3_endpoint: str
    admin_engine: AsyncEngine
    app_engine: AsyncEngine
    admin_factory: async_sessionmaker[AsyncSession]
    app_factory: async_sessionmaker[AsyncSession]
    engines: list[AsyncEngine]
    bucket: str

    def url(self, user: str) -> str:
        return f"postgresql+asyncpg://{user}:{LOCAL_PASSWORD}@127.0.0.1:{self.postgres_port}/{DATABASE}"

    def s3_client(self) -> S3Client:
        return S3Client(self.s3_endpoint, self.bucket, S3_ACCESS_KEY, LOCAL_PASSWORD)

    async def stop(self) -> None:
        for engine in self.engines:
            await engine.dispose()
        result = _compose(self.project, self.compose_file, "down", "--volumes", timeout=60)
        if result.returncode != 0:
            raise RuntimeError(_failure("无法移除知识域 PostgreSQL/MinIO", result))


@asynccontextmanager
async def caller_transaction(
    factory: async_sessionmaker[AsyncSession], scope: CallerScope
) -> AsyncGenerator[AsyncSession]:
    """以 knowledge_app 打开事务并设置 RLS caller 身份。"""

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


async def truncate_knowledge(engine: AsyncEngine) -> None:
    """清空 knowledge schema 的全部业务表，保留迁移历史。"""

    async with engine.begin() as connection:
        rows = await connection.execute(
            text("SELECT tablename FROM pg_tables WHERE schemaname = :schema"), {"schema": SCHEMA}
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


def _published_port(project: str, compose_file: Path, service: str, port: int) -> int:
    result = _compose(project, compose_file, "port", service, str(port))
    if result.returncode != 0:
        raise RuntimeError(_failure(f"无法发现 {service} 端口", result))
    return int(result.stdout.strip().splitlines()[-1].rsplit(":", 1)[1])


async def _wait_for_services(project: str, compose_file: Path, port: int, endpoint: str) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    last_error: Exception | None = None
    async with httpx.AsyncClient(trust_env=False, timeout=2.0) as client:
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
                response = await client.get(f"{endpoint}/minio/health/ready")
                if response.status_code == httpx.codes.OK:
                    return
                last_error = RuntimeError(f"MinIO 健康检查返回 {response.status_code}")
            except (OSError, asyncpg.PostgresError, httpx.HTTPError) as error:
                last_error = error
            await asyncio.sleep(0.25)
    logs = _compose(project, compose_file, "logs", "postgres", "minio")
    raise RuntimeError(f"PostgreSQL/MinIO 未就绪: {last_error}\n{_failure('logs', logs)}")


async def _bootstrap(port: int) -> None:
    connection = await asyncpg.connect(
        user="ars_admin", password=LOCAL_PASSWORD, database=DATABASE, host="127.0.0.1", port=port
    )
    try:
        for role in ROLES:
            await connection.execute(
                f"CREATE ROLE {role} LOGIN PASSWORD '{LOCAL_PASSWORD}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
            )
        await connection.execute(f"CREATE SCHEMA {SCHEMA} AUTHORIZATION {MIGRATOR}")
        await connection.execute(f"GRANT CONNECT ON DATABASE {DATABASE} TO {MIGRATOR}, {APP_ROLE}")
    finally:
        await connection.close()


def _run_migration(project: str, compose_file: Path, repository: Path) -> None:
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
            f"postgresql://{MIGRATOR}:{LOCAL_PASSWORD}@postgres:5432/{DATABASE}",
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
        raise RuntimeError(_failure("无法执行知识域迁移", result))


def _engine(url: str) -> AsyncEngine:
    return create_async_engine(url, poolclass=NullPool)


async def start_knowledge_postgres() -> KnowledgePostgres:
    """启动 postgres + minio，创建角色与 schema，执行 expand 迁移并创建 bucket。"""

    repository = Path(__file__).resolve().parents[3]
    compose_file = repository / "deploy" / "compose" / "compose.yml"
    project = f"ars-d03-{os.getpid()}-{uuid.uuid4().hex}"
    try:
        started = _compose(project, compose_file, "up", "--detach", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure("无法启动 PostgreSQL/MinIO", started))
        port = _published_port(project, compose_file, "postgres", POSTGRES_PORT)
        s3_port = _published_port(project, compose_file, "minio", MINIO_PORT)
        endpoint = f"http://127.0.0.1:{s3_port}"
        await _wait_for_services(project, compose_file, port, endpoint)
        await _bootstrap(port)
        _run_migration(project, compose_file, repository)
        admin_engine = _engine(
            f"postgresql+asyncpg://ars_admin:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}"
        )
        app_engine = _engine(
            f"postgresql+asyncpg://{APP_ROLE}:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}"
        )
        bucket_client = S3Client(endpoint, project, S3_ACCESS_KEY, LOCAL_PASSWORD)
        created = bucket_client.create_bucket()
        if created.status_code not in (200, 409):
            raise RuntimeError(f"无法创建 bucket {project}: {created.status_code}")
        return KnowledgePostgres(
            project=project,
            compose_file=compose_file,
            postgres_port=port,
            s3_endpoint=endpoint,
            admin_engine=admin_engine,
            app_engine=app_engine,
            admin_factory=async_sessionmaker(admin_engine, expire_on_commit=False),
            app_factory=async_sessionmaker(app_engine, expire_on_commit=False),
            engines=[admin_engine, app_engine],
            bucket=project,
        )
    except BaseException:
        _compose(project, compose_file, "down", "--volumes", timeout=60)
        raise
