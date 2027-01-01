"""Gherkin acceptance for features/appwire/startup.feature with real PostgreSQL."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from http import HTTPStatus
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from integration.app.runtime import AppwirePostgres, fetch_migration_history
from pytest_bdd import given, scenarios, then, when

from ars.composition import (
    AppRuntime,
    DatabasePools,
    MigrationBootstrapError,
    ReadinessChecker,
    StartupError,
    create_pools,
    startup,
)
from ars.composition import runtime as runtime_module
from ars.main import create_app
from ars.settings import AppSettings, ConfigurationError

Settings = Callable[..., AppSettings]
_DOMAINS = ("identity", "memory", "mcp")
_REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
_DUMMY_PASSWORD = "appwire-s3-dummy-password-must-not-leak"
_DUMMY_URL = f"postgresql://identity_migrator:{_DUMMY_PASSWORD}@db.invalid:5432/ars"
_UNREACHABLE_IDENTITY_URL = (
    "postgresql+asyncpg://identity_app:local-only-password@127.0.0.1:1/ars_persistence"
)
_READY_BODY = {
    "status": "ready",
    "checks": {"identity": "ok", "memory": "ok", "mcp": "ok"},
    "errors": [],
}
_SLOW_TIMEOUT_SECONDS = 0.01
_MAX_TIMEOUT_ELAPSED_SECONDS = 0.5


def _env_url(user: str, scheme: str = "postgresql+asyncpg") -> str:
    return f"{scheme}://{user}:{_DUMMY_PASSWORD}@db.invalid:5432/ars"


_BASE_ENV = {
    "ARS_CALLER_SCOPE_HMAC_KEY": "appwire-s3-hmac-key-0123456789abcdefgh",
    "ARS_IDENTITY_DATABASE_URL": _env_url("identity_app"),
    "ARS_MEMORY_DATABASE_URL": _env_url("memory_app"),
    "ARS_MCP_DATABASE_URL": _env_url("mcp_app"),
    "ARS_IDENTITY_MIGRATION_DATABASE_URL": _env_url("identity_migrator", "postgresql"),
    "ARS_MEMORY_MIGRATION_DATABASE_URL": _env_url("memory_migrator", "postgresql"),
    "ARS_MCP_MIGRATION_DATABASE_URL": _env_url("mcp_migrator", "postgresql"),
}


class _SlowSession:
    async def __aenter__(self) -> _SlowSession:
        await asyncio.sleep(1.0)
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _SlowPool:
    def factory(self) -> _SlowSession:
        return _SlowSession()


class _SlowPools:
    identity = _SlowPool()
    memory = _SlowPool()
    mcp = _SlowPool()


@pytest.fixture
def app_stack() -> Iterator[ExitStack]:
    with ExitStack() as stack:
        yield stack


@given("a PostgreSQL server with identity, memory and mcp migration targets")
def postgres_server(appwire_postgres: AppwirePostgres) -> None:
    assert appwire_postgres.port > 0


@when("the application starts with complete settings", target_fixture="application")
def start_application(appwire_settings: Settings, app_stack: ExitStack) -> dict[str, Any]:
    settings = appwire_settings()
    client = app_stack.enter_context(TestClient(create_app(settings)))
    return {"client": client, "runtime": client.app.state.runtime, "settings": settings}


@then("health is live and readiness reports every domain ok")
def health_and_readiness_ok(application: dict[str, Any]) -> None:
    client = application["client"]
    runtime: AppRuntime = application["runtime"]
    assert runtime.settings is application["settings"]
    assert isinstance(runtime.migrations, tuple) and runtime.migrations
    assert runtime.closed is False
    health = client.get("/health")
    assert health.status_code == HTTPStatus.OK
    assert health.json() == {"status": "ok"}
    ready = client.get("/ready")
    assert ready.status_code == HTTPStatus.OK
    assert ready.json() == _READY_BODY


@then("every domain records its expand migrations in history")
def migration_history_recorded(appwire_postgres: AppwirePostgres) -> None:
    for domain in _DOMAINS:
        rows = fetch_migration_history(appwire_postgres.port, domain)
        revisions = sorted(
            int(path.name.split("_", 1)[0])
            for path in (_REPOSITORY_ROOT / "migrations" / domain).glob("*.expand.sql")
        )
        assert [revision for phase, revision, _ in rows if phase == "expand"] == [
            str(revision) for revision in revisions
        ]
        assert all(phase == "expand" for phase, _, _ in rows)


@when("the application stops")
def stop_application(app_stack: ExitStack) -> None:
    app_stack.close()


@then("the runtime is closed and all pools are released idempotently")
def runtime_closed(application: dict[str, Any]) -> None:
    runtime: AppRuntime = application["runtime"]
    assert runtime.closed is True
    assert runtime.pools.closed is True
    for pool in (runtime.pools.identity, runtime.pools.memory, runtime.pools.mcp):
        assert pool.closed is True
    asyncio.run(runtime.aclose())
    assert runtime.closed is True


@given("an environment missing required startup variables", target_fixture="env")
def missing_environment() -> dict[str, str]:
    return {
        name: value
        for name, value in _BASE_ENV.items()
        if name not in {"ARS_CALLER_SCOPE_HMAC_KEY", "ARS_MCP_DATABASE_URL"}
    }


@given("an environment with an invalid startup variable", target_fixture="env")
def invalid_environment() -> dict[str, str]:
    return _BASE_ENV | {
        "ARS_CALLER_SCOPE_HMAC_KEY": "short-hmac-key",
        "ARS_IDENTITY_DATABASE_URL": _BASE_ENV["ARS_IDENTITY_DATABASE_URL"].replace(
            "postgresql+asyncpg://", "postgresql://"
        ),
    }


@when(
    "the application factory loads settings from the environment",
    target_fixture="configuration_error",
)
def factory_rejected(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> ConfigurationError:
    monkeypatch.setattr(os, "environ", env)
    with pytest.raises(ConfigurationError) as caught:
        create_app()
    return caught.value


def _assert_no_values(message: str) -> None:
    assert _DUMMY_PASSWORD not in message
    for value in _BASE_ENV.values():
        assert value not in message
    assert "short-hmac-key" not in message


@then("configuration fails listing the missing variables without values")
def missing_variables_reported(configuration_error: ConfigurationError) -> None:
    message = str(configuration_error)
    assert "ARS_CALLER_SCOPE_HMAC_KEY: missing" in message
    assert "ARS_MCP_DATABASE_URL: missing" in message
    _assert_no_values(message)


@then("configuration fails listing the invalid variable without values")
def invalid_variable_reported(configuration_error: ConfigurationError) -> None:
    message = str(configuration_error)
    assert "ARS_CALLER_SCOPE_HMAC_KEY: must be at least 32 bytes" in message
    assert "ARS_IDENTITY_DATABASE_URL: must use the postgresql+asyncpg:// scheme" in message
    _assert_no_values(message)


@given(
    "settings whose identity expand migration SQL fails in a temporary root",
    target_fixture="failing_settings",
)
def failing_migrations(tmp_path: Path, appwire_settings: Settings) -> AppSettings:
    root = tmp_path / "migrations"
    shutil.copytree(_REPOSITORY_ROOT / "migrations" / "_runner", root / "_runner")
    for domain in _DOMAINS:
        (root / domain).mkdir()
    (root / "identity" / "0008_failing.expand.sql").write_text(
        "SELECT 1 FROM ars_appwire_s3_missing_table;\n", encoding="utf-8"
    )
    return appwire_settings(migrations_root=root)


@when("the application starts with those settings", target_fixture="startup_error")
def start_with_failing_migrations(failing_settings: AppSettings) -> StartupError:
    with pytest.raises(StartupError) as caught, TestClient(create_app(failing_settings)):
        pass
    return caught.value


@then("startup fails with an explicit sanitized error")
def startup_failure_sanitized(startup_error: StartupError) -> None:
    message = str(startup_error)
    assert "expand migrations for identity failed with exit code 1" in message
    assert "revision 8" in message
    assert "0008_failing.expand.sql" in message
    assert _DUMMY_PASSWORD not in message
    assert "local-only-password" not in message
    rendered = "".join(traceback.format_exception(startup_error))
    assert "local-only-password" not in rendered
    assert "postgresql://" not in rendered


def _environment_for(settings: AppSettings) -> dict[str, str]:
    return {
        "ARS_CALLER_SCOPE_HMAC_KEY": settings.caller_scope_hmac_key.decode("utf-8"),
        "ARS_IDENTITY_DATABASE_URL": settings.identity_database_url,
        "ARS_MEMORY_DATABASE_URL": settings.memory_database_url,
        "ARS_MCP_DATABASE_URL": settings.mcp_database_url,
        "ARS_IDENTITY_MIGRATION_DATABASE_URL": settings.identity_migration_database_url,
        "ARS_MEMORY_MIGRATION_DATABASE_URL": settings.memory_migration_database_url,
        "ARS_MCP_MIGRATION_DATABASE_URL": settings.mcp_migration_database_url,
        "ARS_MIGRATIONS_ROOT": str(settings.migrations_root),
        "ARS_PSQL_BIN": settings.psql_bin,
        "ARS_READINESS_TIMEOUT_SECONDS": str(settings.readiness_timeout_seconds),
    }


def test_default_environment_factory_starts_and_reports_ready(
    monkeypatch: pytest.MonkeyPatch, appwire_settings: Settings
) -> None:
    settings = appwire_settings()
    monkeypatch.setattr(os, "environ", _environment_for(settings))
    with TestClient(create_app()) as client:
        response = client.get("/ready")
        assert response.status_code == HTTPStatus.OK
        assert response.json() == _READY_BODY


def test_readiness_reports_unreachable_database_without_details(
    appwire_settings: Settings,
) -> None:
    pools = create_pools(appwire_settings(identity_database_url=_UNREACHABLE_IDENTITY_URL))
    try:
        report = asyncio.run(ReadinessChecker(pools, 1.0).check())
        assert report == {
            "status": "not_ready",
            "checks": {"identity": "unavailable", "memory": "ok", "mcp": "ok"},
            "errors": [{"code": "database_unavailable", "component": "identity"}],
        }
        rendered = json.dumps(report)
        assert "postgresql" not in rendered
        assert "127.0.0.1" not in rendered
        assert "local-only-password" not in rendered
    finally:
        asyncio.run(pools.aclose())


def test_readiness_timeout_marks_slow_domains_unavailable() -> None:
    checker = ReadinessChecker(cast(DatabasePools, _SlowPools()), _SLOW_TIMEOUT_SECONDS)
    started = time.monotonic()
    report = asyncio.run(checker.check())
    assert time.monotonic() - started < _MAX_TIMEOUT_ELAPSED_SECONDS
    assert report == {
        "status": "not_ready",
        "checks": {"identity": "unavailable", "memory": "unavailable", "mcp": "unavailable"},
        "errors": [
            {"code": "database_unavailable", "component": "identity"},
            {"code": "database_unavailable", "component": "memory"},
            {"code": "database_unavailable", "component": "mcp"},
        ],
    }
    rendered = json.dumps(report)
    assert "TimeoutError" not in rendered
    assert "postgresql" not in rendered


def test_startup_wraps_migration_timeout_cause_without_leaking_dsn(
    monkeypatch: pytest.MonkeyPatch, appwire_settings: Settings
) -> None:
    settings = appwire_settings()
    error = MigrationBootstrapError("expand migrations for identity timed out after 120s")
    error.__cause__ = subprocess.TimeoutExpired(["runner", "--database-url", _DUMMY_URL], 120)

    def fail(_: AppSettings) -> tuple[str, ...]:
        raise error

    monkeypatch.setattr(runtime_module, "run_expand_migrations", fail)
    with pytest.raises(StartupError) as caught:
        asyncio.run(startup(settings))
    message = str(caught.value)
    assert "identity" in message
    assert "timed out after 120s" in message
    assert _DUMMY_PASSWORD not in message
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__ is True
    rendered = "".join(traceback.format_exception(caught.value))
    assert _DUMMY_PASSWORD not in rendered
    assert _DUMMY_URL not in rendered


def test_startup_wraps_composition_errors_and_releases_created_pools(
    monkeypatch: pytest.MonkeyPatch, appwire_settings: Settings
) -> None:
    settings = appwire_settings()
    real_create_pools = runtime_module.create_pools

    def ok(_: AppSettings) -> tuple[str, ...]:
        return ("expand ok",)

    def fail_create(_: AppSettings) -> DatabasePools:
        raise RuntimeError(f"create failed {_DUMMY_PASSWORD}")

    monkeypatch.setattr(runtime_module, "run_expand_migrations", ok)
    monkeypatch.setattr(runtime_module, "create_pools", fail_create)
    with pytest.raises(StartupError) as caught:
        asyncio.run(startup(settings))
    message = str(caught.value)
    assert "composition" in message and "RuntimeError" in message
    assert _DUMMY_PASSWORD not in message
    assert _DUMMY_PASSWORD not in "".join(traceback.format_exception(caught.value))

    created: list[DatabasePools] = []

    def capture_create(current: AppSettings) -> DatabasePools:
        pools = real_create_pools(current)
        created.append(pools)
        return pools

    def fail_checker(*_: object) -> ReadinessChecker:
        raise RuntimeError(f"checker failed {_DUMMY_PASSWORD}")

    monkeypatch.setattr(runtime_module, "create_pools", capture_create)
    monkeypatch.setattr(runtime_module, "ReadinessChecker", fail_checker)
    with pytest.raises(StartupError) as caught:
        asyncio.run(startup(settings))
    assert "composition" in str(caught.value) and "RuntimeError" in str(caught.value)
    assert _DUMMY_PASSWORD not in str(caught.value)
    assert len(created) == 1 and created[0].closed is True


scenarios("../../../features/appwire/startup.feature")
