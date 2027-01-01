"""AppSettings.from_environment 的解析、边界与 fail-closed 错误分支。"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from ars.settings import AppSettings, ConfigurationError, DatabaseSettings, MigrationTarget

_HMAC_KEY = "unit-test-hmac-key-must-not-leak-0123456789"
_PASSWORD = "unit-test-dsn-password-must-not-leak"
_REQUIRED_ENV = {
    "ARS_CALLER_SCOPE_HMAC_KEY": _HMAC_KEY,
    "ARS_IDENTITY_DATABASE_URL": (
        f"postgresql+asyncpg://identity_app:{_PASSWORD}@db:5432/identity"
    ),
    "ARS_MEMORY_DATABASE_URL": f"postgresql+asyncpg://memory_app:{_PASSWORD}@db:5432/memory",
    "ARS_MCP_DATABASE_URL": f"postgresql+asyncpg://mcp_app:{_PASSWORD}@db:5432/mcp",
    "ARS_IDENTITY_MIGRATION_DATABASE_URL": (
        f"postgresql://identity_migrator:{_PASSWORD}@db:5432/identity"
    ),
    "ARS_MEMORY_MIGRATION_DATABASE_URL": (
        f"postgresql://memory_migrator:{_PASSWORD}@db:5432/memory"
    ),
    "ARS_MCP_MIGRATION_DATABASE_URL": f"postgresql://mcp_migrator:{_PASSWORD}@db:5432/mcp",
}
_RUNTIME_URLS = ("ARS_IDENTITY_DATABASE_URL", "ARS_MEMORY_DATABASE_URL", "ARS_MCP_DATABASE_URL")
_MIGRATION_URLS = (
    "ARS_IDENTITY_MIGRATION_DATABASE_URL",
    "ARS_MEMORY_MIGRATION_DATABASE_URL",
    "ARS_MCP_MIGRATION_DATABASE_URL",
)
_INTEGER_SETTINGS = ("ARS_DB_POOL_SIZE", "ARS_DB_MAX_OVERFLOW", "ARS_DB_POOL_RECYCLE_SECONDS")
_FLOAT_SETTINGS = ("ARS_DB_POOL_TIMEOUT_SECONDS", "ARS_READINESS_TIMEOUT_SECONDS")
_INTEGER_BOUNDS = {
    "ARS_DB_POOL_SIZE": ("1", "100", "0", "101", "pool_size"),
    "ARS_DB_MAX_OVERFLOW": ("0", "100", "-1", "101", "max_overflow"),
    "ARS_DB_POOL_RECYCLE_SECONDS": ("0", "86400", "-1", "86401", "pool_recycle_seconds"),
}
_SECRETS = (_HMAC_KEY, _PASSWORD)
_DEFAULT_DATABASE = DatabaseSettings(
    pool_size=5,
    max_overflow=5,
    pool_timeout_seconds=30.0,
    pool_recycle_seconds=1800,
)
_DEFAULT_MIGRATIONS_ROOT = Path("migrations")
_DEFAULT_READINESS_TIMEOUT_SECONDS = 2.0
_POOL_TIMEOUT_MIN_SECONDS = 0.1
_POOL_TIMEOUT_MAX_SECONDS = 300.0
_READINESS_TIMEOUT_MIN_SECONDS = 0.1
_READINESS_TIMEOUT_MAX_SECONDS = 30.0


def _env(**overrides: str | None) -> dict[str, str]:
    env = dict(_REQUIRED_ENV)
    for name, value in overrides.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    return env


def _load(monkeypatch: pytest.MonkeyPatch, env: Mapping[str, str]) -> AppSettings:
    monkeypatch.setattr(os, "environ", dict(env))
    return AppSettings.from_environment()


def _load_error(monkeypatch: pytest.MonkeyPatch, env: Mapping[str, str]) -> str:
    monkeypatch.setattr(os, "environ", dict(env))
    with pytest.raises(ConfigurationError) as caught:
        AppSettings.from_environment()
    message = str(caught.value)
    assert message.startswith("invalid configuration: ")
    for secret in _SECRETS:
        assert secret not in message
    return message


def test_defaults_are_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _load(monkeypatch, _env())
    assert settings.caller_scope_hmac_key == _HMAC_KEY.encode("utf-8")
    assert settings.identity_database_url == _REQUIRED_ENV["ARS_IDENTITY_DATABASE_URL"]
    assert settings.memory_database_url == _REQUIRED_ENV["ARS_MEMORY_DATABASE_URL"]
    assert settings.mcp_database_url == _REQUIRED_ENV["ARS_MCP_DATABASE_URL"]
    assert (
        settings.identity_migration_database_url
        == (_REQUIRED_ENV["ARS_IDENTITY_MIGRATION_DATABASE_URL"])
    )
    assert (
        settings.memory_migration_database_url
        == (_REQUIRED_ENV["ARS_MEMORY_MIGRATION_DATABASE_URL"])
    )
    assert settings.mcp_migration_database_url == _REQUIRED_ENV["ARS_MCP_MIGRATION_DATABASE_URL"]
    assert settings.database == _DEFAULT_DATABASE
    assert settings.migrations_root == _DEFAULT_MIGRATIONS_ROOT
    assert settings.psql_bin == "psql"
    assert settings.readiness_timeout_seconds == _DEFAULT_READINESS_TIMEOUT_SECONDS


def test_custom_optional_values_are_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _load(
        monkeypatch,
        _env(
            ARS_MIGRATIONS_ROOT="/srv/ars/migrations",
            ARS_PSQL_BIN="/usr/bin/psql",
            ARS_DB_POOL_SIZE="100",
            ARS_DB_MAX_OVERFLOW="0",
            ARS_DB_POOL_TIMEOUT_SECONDS="0.1",
            ARS_DB_POOL_RECYCLE_SECONDS="86400",
            ARS_READINESS_TIMEOUT_SECONDS="30",
        ),
    )
    assert settings.database == DatabaseSettings(
        pool_size=100,
        max_overflow=0,
        pool_timeout_seconds=_POOL_TIMEOUT_MIN_SECONDS,
        pool_recycle_seconds=86400,
    )
    assert settings.migrations_root == Path("/srv/ars/migrations")
    assert settings.psql_bin == "/usr/bin/psql"
    assert settings.readiness_timeout_seconds == _READINESS_TIMEOUT_MAX_SECONDS


def test_migrations_root_is_normalized_to_path(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _load(monkeypatch, _env(ARS_MIGRATIONS_ROOT="./custom/migrations"))
    assert settings.migrations_root == Path("custom/migrations")
    assert isinstance(settings.migrations_root, Path)


@pytest.mark.parametrize("name", sorted(_REQUIRED_ENV))
def test_required_variable_missing_is_rejected(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    message = _load_error(monkeypatch, _env(**{name: None}))
    assert f"{name}: missing" in message


@pytest.mark.parametrize("name", sorted(_REQUIRED_ENV))
def test_required_variable_empty_is_rejected(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    message = _load_error(monkeypatch, _env(**{name: ""}))
    assert f"{name}: must not be empty" in message


@pytest.mark.parametrize("name", _RUNTIME_URLS)
@pytest.mark.parametrize(
    "url",
    [
        f"postgresql://identity_app:{_PASSWORD}@db:5432/identity",
        f"mysql://identity_app:{_PASSWORD}@db:5432/identity",
    ],
)
def test_runtime_database_url_requires_asyncpg_scheme(
    monkeypatch: pytest.MonkeyPatch, name: str, url: str
) -> None:
    message = _load_error(monkeypatch, _env(**{name: url}))
    assert f"{name}: must use the postgresql+asyncpg:// scheme" in message


@pytest.mark.parametrize("name", _MIGRATION_URLS)
@pytest.mark.parametrize(
    "url",
    [
        f"postgresql+asyncpg://identity_migrator:{_PASSWORD}@db:5432/identity",
        f"mysql://identity_migrator:{_PASSWORD}@db:5432/identity",
    ],
)
def test_migration_database_url_requires_postgresql_scheme(
    monkeypatch: pytest.MonkeyPatch, name: str, url: str
) -> None:
    message = _load_error(monkeypatch, _env(**{name: url}))
    assert f"{name}: must use the postgresql:// scheme" in message


def test_hmac_key_shorter_than_32_bytes_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    short_key = "k" * 31
    message = _load_error(monkeypatch, _env(ARS_CALLER_SCOPE_HMAC_KEY=short_key))
    assert "ARS_CALLER_SCOPE_HMAC_KEY: must be at least 32 bytes" in message
    assert short_key not in message


def test_hmac_key_of_32_bytes_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    key = "k" * 32
    settings = _load(monkeypatch, _env(ARS_CALLER_SCOPE_HMAC_KEY=key))
    assert settings.caller_scope_hmac_key == key.encode("utf-8")


@pytest.mark.parametrize("name", _INTEGER_SETTINGS)
@pytest.mark.parametrize("raw", ["true", "false", "abc", "5.0", ""])
def test_integer_pool_settings_must_be_integers(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str
) -> None:
    message = _load_error(monkeypatch, _env(**{name: raw}))
    assert f"{name}: must be an integer" in message


@pytest.mark.parametrize("name", _INTEGER_BOUNDS)
def test_integer_pool_bounds(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    low, high, below, above, attribute = _INTEGER_BOUNDS[name]
    assert getattr(_load(monkeypatch, _env(**{name: low})).database, attribute) == int(low)
    assert getattr(_load(monkeypatch, _env(**{name: high})).database, attribute) == int(high)
    for raw in (below, above):
        message = _load_error(monkeypatch, _env(**{name: raw}))
        assert f"{name}: must be between" in message


@pytest.mark.parametrize("name", _FLOAT_SETTINGS)
@pytest.mark.parametrize("raw", ["true", "abc", ""])
def test_float_pool_settings_must_be_numbers(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str
) -> None:
    message = _load_error(monkeypatch, _env(**{name: raw}))
    assert f"{name}: must be a number" in message


@pytest.mark.parametrize("name", _FLOAT_SETTINGS)
@pytest.mark.parametrize("raw", ["nan", "inf", "-inf"])
def test_float_pool_settings_must_be_finite(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str
) -> None:
    message = _load_error(monkeypatch, _env(**{name: raw}))
    assert f"{name}: must be a finite number" in message


def test_pool_timeout_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    low = _load(monkeypatch, _env(ARS_DB_POOL_TIMEOUT_SECONDS="0.1"))
    assert low.database.pool_timeout_seconds == _POOL_TIMEOUT_MIN_SECONDS
    high = _load(monkeypatch, _env(ARS_DB_POOL_TIMEOUT_SECONDS="300"))
    assert high.database.pool_timeout_seconds == _POOL_TIMEOUT_MAX_SECONDS
    for raw in ("0.09", "300.1"):
        message = _load_error(monkeypatch, _env(ARS_DB_POOL_TIMEOUT_SECONDS=raw))
        assert "ARS_DB_POOL_TIMEOUT_SECONDS: must be between" in message


def test_readiness_timeout_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    low = _load(monkeypatch, _env(ARS_READINESS_TIMEOUT_SECONDS="0.1"))
    assert low.readiness_timeout_seconds == _READINESS_TIMEOUT_MIN_SECONDS
    high = _load(monkeypatch, _env(ARS_READINESS_TIMEOUT_SECONDS="30"))
    assert high.readiness_timeout_seconds == _READINESS_TIMEOUT_MAX_SECONDS
    for raw in ("0.09", "30.1"):
        message = _load_error(monkeypatch, _env(ARS_READINESS_TIMEOUT_SECONDS=raw))
        assert "ARS_READINESS_TIMEOUT_SECONDS: must be between" in message


@pytest.mark.parametrize("name", ["ARS_MIGRATIONS_ROOT", "ARS_PSQL_BIN"])
def test_optional_strings_reject_empty(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    message = _load_error(monkeypatch, _env(**{name: ""}))
    assert f"{name}: must not be empty" in message


def test_migration_targets_use_fixed_domain_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _load(monkeypatch, _env())
    targets = settings.migration_targets
    assert all(isinstance(target, MigrationTarget) for target in targets)
    assert [(target.domain, target.database_url) for target in targets] == [
        ("identity", _REQUIRED_ENV["ARS_IDENTITY_MIGRATION_DATABASE_URL"]),
        ("memory", _REQUIRED_ENV["ARS_MEMORY_MIGRATION_DATABASE_URL"]),
        ("mcp", _REQUIRED_ENV["ARS_MCP_MIGRATION_DATABASE_URL"]),
    ]
    for target in targets:
        assert _PASSWORD not in repr(target)


def test_repr_hides_secrets_and_reports_non_secret_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _load(monkeypatch, _env())
    for rendered in (repr(settings), str(settings), repr(settings.database)):
        for secret in (*_SECRETS, *_REQUIRED_ENV.values()):
            assert secret not in rendered
    assert "psql_bin='psql'" in repr(settings)


def test_all_problems_are_aggregated(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _env(ARS_CALLER_SCOPE_HMAC_KEY="short", ARS_DB_POOL_SIZE="0", ARS_PSQL_BIN="")
    del env["ARS_MCP_DATABASE_URL"]
    message = _load_error(monkeypatch, env)
    assert "ARS_CALLER_SCOPE_HMAC_KEY: must be at least 32 bytes" in message
    assert "ARS_MCP_DATABASE_URL: missing" in message
    assert "ARS_DB_POOL_SIZE: must be between 1 and 100" in message
    assert "ARS_PSQL_BIN: must not be empty" in message
    assert "short" not in message


def test_settings_are_immutable(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _load(monkeypatch, _env())
    with pytest.raises(FrozenInstanceError):
        settings.__setattr__("psql_bin", "replacement")
    with pytest.raises(FrozenInstanceError):
        settings.database.__setattr__("pool_size", 9)
