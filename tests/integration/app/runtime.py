"""Real PostgreSQL harness for the APPWIRE composition bootstrap tests."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shlex
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import asyncpg
from joserfc import jwk, jws
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.jws import public_key_fingerprint
from ars.settings import AppSettings, DatabaseSettings

LOCAL_PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
DOMAINS = ("identity", "memory", "mcp")
REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = REPOSITORY_ROOT / "deploy" / "compose" / "compose.yml"
MIGRATIONS_ROOT = REPOSITORY_ROOT / "migrations"
HMAC_KEY = b"appwire-s2-hmac-key-0123456789abcdefgh"
MEMORY_SCOPES = ("memory:admin", "memory:caller")
MEMORY_AUDIENCE = "ars://resource/memory"
MEMORY_WORKSPACE = "memory"
MEMORY_ISSUER = "https://issuer.example.test"
MEMORY_SESSION_ISSUER = "https://sessions.example.test"
MEMORY_KEY_ID = "memory-key-one"
MEMORY_SESSION_ID = "session-one"
MEMORY_SESSION_EPOCH = "epoch-one"

# fmt: off
_GUC_SQL = ("SELECT set_config('app.tenant_id', :t, true), "
            "set_config('app.caller_id', :c, true)")
_CLIENT_SQL = "SELECT identity.register_client(:t, :c, :c, CAST(:s AS text[]), :d, :op, :ev)"
_ISSUER_SQL = ("SELECT identity.register_issuer_scope(:t, :c, :i, CAST(:s AS text[]), "
               ":d, :nb, :na, :op, :ev)")
_KEY_SQL = ("SELECT identity.register_signing_key(:t, :c, :i, :kid, :pk, :fp, 'EdDSA', "
            "CAST(:cl AS text[]), CAST(:aud AS text[]), CAST(:ws AS text[]), "
            "CAST(:eui AS text[]), CAST(:ag AS text[]), CAST(:ags AS text[]), "
            "CAST(:ssi AS text[]), 'CALLER_ASSERTED', :nb, :na, :op, :ev)")
_SESSION_SQL = ("SELECT identity.register_session(:t, :c, :ssi, :sid, :se, :c, :i, :kid, "
                ":nb, :na, :op, :ev)")

def runtime_url(user: str, port: int) -> str:
    return f"postgresql+asyncpg://{user}:{LOCAL_PASSWORD}@127.0.0.1:{port}/{DATABASE}"

def _digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()

@asynccontextmanager
async def identity_session_factory(
    port: int,
) -> AsyncGenerator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(runtime_url("identity_app", port), poolclass=NullPool)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()

@asynccontextmanager
async def identity_transaction(factory: async_sessionmaker[AsyncSession],
                               tenant_id: str, caller_id: str) -> AsyncGenerator[AsyncSession]:
    async with factory() as session, session.begin():
        await session.execute(text(_GUC_SQL), {"t": tenant_id, "c": caller_id})
        yield session

async def register_memory_client(factory: async_sessionmaker[AsyncSession], *,
                                 tenant_id: str, caller_id: str,
                                 scopes: tuple[str, ...] = MEMORY_SCOPES) -> None:
    ordered = tuple(sorted(scopes))
    async with identity_transaction(factory, tenant_id, caller_id) as session:
        await session.execute(text(_CLIENT_SQL), {
            "t": tenant_id, "c": caller_id, "s": list(ordered), "d": scope_set_digest(ordered),
            "op": uuid.uuid4(), "ev": _digest("client")})

async def seed_memory_actor(factory: async_sessionmaker[AsyncSession], *,
                            tenant_id: str, caller_id: str) -> str:
    """按 memory audience/workspace/scope 种子真实 Ed25519 assertion 及其身份事实。"""
    now = datetime.now(UTC)
    seconds = int(now.timestamp())
    scopes = tuple(sorted(MEMORY_SCOPES))
    key = jwk.generate_key("OKP", "Ed25519", {"kid": MEMORY_KEY_ID}, private=True)
    material = key.as_dict(private=False)
    public_key = json.dumps({"crv": material["crv"], "kty": material["kty"],
                             "x": material["x"]}, separators=(",", ":"), sort_keys=True)
    claims: dict[str, object] = {
        "iss": MEMORY_ISSUER, "aud": MEMORY_AUDIENCE, "sub": "subject-one",
        "caller_id": caller_id, "tenant_id": tenant_id, "workspace_scope": [MEMORY_WORKSPACE],
        "end_user": {"issuer": "https://idp.example.test", "subject": "user-one"},
        "agent": {"issuer": MEMORY_ISSUER, "id": "agent-one"},
        "session": {"issuer": MEMORY_SESSION_ISSUER, "id": MEMORY_SESSION_ID,
                    "epoch": MEMORY_SESSION_EPOCH},
        "delegation_chain": [], "scope": ["memory:caller"],
        "iat": seconds - 10, "nbf": seconds - 10, "exp": seconds + 300,
        "jti": f"jti-{uuid.uuid4().hex}",
    }
    base = {"t": tenant_id, "c": caller_id, "i": MEMORY_ISSUER, "kid": MEMORY_KEY_ID,
            "nb": now - timedelta(minutes=1), "na": now + timedelta(hours=1)}
    async with identity_transaction(factory, tenant_id, caller_id) as session:
        await session.execute(text(_CLIENT_SQL), base | {
            "s": list(scopes), "d": scope_set_digest(scopes),
            "op": uuid.uuid4(), "ev": _digest("client")})
        await session.execute(text(_ISSUER_SQL), base | {
            "s": list(scopes), "d": scope_set_digest(scopes), "na": now + timedelta(hours=2),
            "op": uuid.uuid4(), "ev": _digest("issuer")})
        await session.execute(text(_KEY_SQL), base | {
            "pk": public_key, "fp": public_key_fingerprint(public_key), "cl": [caller_id],
            "aud": [MEMORY_AUDIENCE], "ws": [MEMORY_WORKSPACE],
            "eui": ["https://idp.example.test"], "ag": ["agent-one"], "ags": list(scopes),
            "ssi": [MEMORY_SESSION_ISSUER], "op": uuid.uuid4(), "ev": _digest("key")})
        await session.execute(text(_SESSION_SQL), base | {
            "ssi": MEMORY_SESSION_ISSUER, "sid": MEMORY_SESSION_ID,
            "se": MEMORY_SESSION_EPOCH, "op": uuid.uuid4(), "ev": _digest("session")})
    return jws.serialize_compact(
        {"alg": "EdDSA", "kid": MEMORY_KEY_ID, "typ": "JWT"},
        json.dumps(claims, separators=(",", ":"), sort_keys=True), key, algorithms={"EdDSA"})
# fmt: on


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
    project = f"ars-appwire-s4-{uuid.uuid4().hex}"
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
    script = Path(tempfile.mkdtemp(prefix="ars-appwire-s4-psql-")) / "psql"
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
