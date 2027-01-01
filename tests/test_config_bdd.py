"""Gherkin 验收：绑定 features/appwire/configuration.feature 的全部场景。"""

from __future__ import annotations

import os
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.settings import AppSettings, ConfigurationError, DatabaseSettings

_DUMMY_HMAC_KEY = "bdd-dummy-hmac-key-must-not-leak-0123456789"
_DUMMY_PASSWORD = "bdd-dummy-dsn-password-must-not-leak"
_BASE_ENV = {
    "ARS_CALLER_SCOPE_HMAC_KEY": _DUMMY_HMAC_KEY,
    "ARS_IDENTITY_DATABASE_URL": (
        f"postgresql+asyncpg://identity_app:{_DUMMY_PASSWORD}@db.internal:5432/ars_identity"
    ),
    "ARS_MEMORY_DATABASE_URL": (
        f"postgresql+asyncpg://memory_app:{_DUMMY_PASSWORD}@db.internal:5432/ars_memory"
    ),
    "ARS_MCP_DATABASE_URL": (
        f"postgresql+asyncpg://mcp_app:{_DUMMY_PASSWORD}@db.internal:5432/ars_mcp"
    ),
    "ARS_IDENTITY_MIGRATION_DATABASE_URL": (
        f"postgresql://identity_migrator:{_DUMMY_PASSWORD}@db.internal:5432/ars_identity"
    ),
    "ARS_MEMORY_MIGRATION_DATABASE_URL": (
        f"postgresql://memory_migrator:{_DUMMY_PASSWORD}@db.internal:5432/ars_memory"
    ),
    "ARS_MCP_MIGRATION_DATABASE_URL": (
        f"postgresql://mcp_migrator:{_DUMMY_PASSWORD}@db.internal:5432/ars_mcp"
    ),
}
_DEFAULT_DATABASE = DatabaseSettings(
    pool_size=5,
    max_overflow=5,
    pool_timeout_seconds=30.0,
    pool_recycle_seconds=1800,
)
_DEFAULT_READINESS_TIMEOUT_SECONDS = 2.0


@given("a complete application environment", target_fixture="env")
def complete_environment() -> dict[str, str]:
    return dict(_BASE_ENV)


@given(
    "an application environment missing the HMAC key and the mcp database URL",
    target_fixture="env",
)
def missing_required_environment() -> dict[str, str]:
    return {
        name: value
        for name, value in _BASE_ENV.items()
        if name not in {"ARS_CALLER_SCOPE_HMAC_KEY", "ARS_MCP_DATABASE_URL"}
    }


@given(
    "an application environment with invalid database URL schemes and a short HMAC key",
    target_fixture="env",
)
def invalid_values_environment() -> dict[str, str]:
    return _BASE_ENV | {
        "ARS_CALLER_SCOPE_HMAC_KEY": "short-hmac-key",
        "ARS_IDENTITY_DATABASE_URL": (
            f"postgresql://identity_app:{_DUMMY_PASSWORD}@db.internal:5432/ars_identity"
        ),
        "ARS_MCP_MIGRATION_DATABASE_URL": (
            f"postgresql+asyncpg://mcp_migrator:{_DUMMY_PASSWORD}@db.internal:5432/ars_mcp"
        ),
    }


@given("an application environment with out-of-range database pool settings", target_fixture="env")
def out_of_range_environment() -> dict[str, str]:
    return _BASE_ENV | {"ARS_DB_POOL_SIZE": "0", "ARS_READINESS_TIMEOUT_SECONDS": "45"}


@when("the application settings are loaded from the environment", target_fixture="settings")
def load_settings(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> AppSettings:
    monkeypatch.setattr(os, "environ", env)
    return AppSettings.from_environment()


@when("loading the application settings is rejected", target_fixture="error")
def load_settings_rejected(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
) -> ConfigurationError:
    monkeypatch.setattr(os, "environ", env)
    with pytest.raises(ConfigurationError) as caught:
        AppSettings.from_environment()
    return caught.value


@then("the settings expose every configured value")
def settings_expose_values(settings: AppSettings) -> None:
    assert settings.caller_scope_hmac_key == _DUMMY_HMAC_KEY.encode("utf-8")
    assert settings.identity_database_url == _BASE_ENV["ARS_IDENTITY_DATABASE_URL"]
    assert settings.memory_database_url == _BASE_ENV["ARS_MEMORY_DATABASE_URL"]
    assert settings.mcp_database_url == _BASE_ENV["ARS_MCP_DATABASE_URL"]
    assert (
        settings.identity_migration_database_url
        == (_BASE_ENV["ARS_IDENTITY_MIGRATION_DATABASE_URL"])
    )
    assert (
        settings.memory_migration_database_url == (_BASE_ENV["ARS_MEMORY_MIGRATION_DATABASE_URL"])
    )
    assert settings.mcp_migration_database_url == _BASE_ENV["ARS_MCP_MIGRATION_DATABASE_URL"]
    assert settings.database == _DEFAULT_DATABASE
    assert settings.migrations_root == Path("migrations")
    assert settings.psql_bin == "psql"
    assert settings.readiness_timeout_seconds == _DEFAULT_READINESS_TIMEOUT_SECONDS
    assert [target.domain for target in settings.migration_targets] == ["identity", "memory", "mcp"]


@then("the settings are immutable and hide secrets in their representation")
def settings_immutable_and_hidden(settings: AppSettings) -> None:
    with pytest.raises(FrozenInstanceError):
        settings.__setattr__("psql_bin", "replacement")
    rendered = repr(settings)
    for value in _BASE_ENV.values():
        assert value not in rendered


@then("the configuration error lists the missing variables")
def error_lists_missing_variables(error: ConfigurationError) -> None:
    message = str(error)
    assert "ARS_CALLER_SCOPE_HMAC_KEY: missing" in message
    assert "ARS_MCP_DATABASE_URL: missing" in message


@then("the configuration error lists the invalid variables")
def error_lists_invalid_variables(error: ConfigurationError) -> None:
    message = str(error)
    assert "ARS_CALLER_SCOPE_HMAC_KEY: must be at least 32 bytes" in message
    assert "ARS_IDENTITY_DATABASE_URL: must use the postgresql+asyncpg:// scheme" in message
    assert "ARS_MCP_MIGRATION_DATABASE_URL: must use the postgresql:// scheme" in message


@then("the configuration error lists the out-of-range variables")
def error_lists_out_of_range_variables(error: ConfigurationError) -> None:
    message = str(error)
    assert "ARS_DB_POOL_SIZE: must be between 1 and 100" in message
    assert "ARS_READINESS_TIMEOUT_SECONDS: must be between 0.1 and 30.0" in message


@then("the configuration error does not reveal any configured value")
def error_hides_values(error: ConfigurationError) -> None:
    message = str(error)
    for value in _BASE_ENV.values():
        assert value not in message
    assert "short-hmac-key" not in message
    assert "45" not in message


scenarios("../features/appwire/configuration.feature")
