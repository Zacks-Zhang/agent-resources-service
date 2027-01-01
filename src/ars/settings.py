"""应用启动配置：从环境变量解析并 fail-closed 校验，错误与 repr 不泄露配置值。"""

from __future__ import annotations

import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

_HMAC_KEY_ENV = "ARS_CALLER_SCOPE_HMAC_KEY"
_RUNTIME_URL_SCHEME = "postgresql+asyncpg://"
_MIGRATION_URL_SCHEME = "postgresql://"
_MIN_HMAC_KEY_BYTES = 32
_INTEGER_PATTERN = re.compile(r"-?[0-9]+")
_DEFAULT_MIGRATIONS_ROOT = "./migrations"
_DEFAULT_PSQL_BIN = "psql"


class ConfigurationError(Exception):
    """启动配置缺失或非法；消息只列出变量名与原因，不回显任何配置值。"""


@dataclass(frozen=True)
class DatabaseSettings:
    """identity/memory/mcp 运行时连接池共用参数。"""

    pool_size: int
    max_overflow: int
    pool_timeout_seconds: float
    pool_recycle_seconds: int


@dataclass(frozen=True)
class MigrationTarget:
    """单个域的 expand 迁移目标；使用 migrator DSN，不用于运行时连接池。"""

    domain: str
    database_url: str = field(repr=False)


@dataclass(frozen=True)
class AppSettings:
    """全部启动配置；secret 与 DSN 字段不进入 repr。"""

    caller_scope_hmac_key: bytes = field(repr=False)
    identity_database_url: str = field(repr=False)
    memory_database_url: str = field(repr=False)
    mcp_database_url: str = field(repr=False)
    identity_migration_database_url: str = field(repr=False)
    memory_migration_database_url: str = field(repr=False)
    mcp_migration_database_url: str = field(repr=False)
    database: DatabaseSettings
    migrations_root: Path
    psql_bin: str
    readiness_timeout_seconds: float

    @property
    def migration_targets(self) -> tuple[MigrationTarget, ...]:
        return (
            MigrationTarget("identity", self.identity_migration_database_url),
            MigrationTarget("memory", self.memory_migration_database_url),
            MigrationTarget("mcp", self.mcp_migration_database_url),
        )

    @classmethod
    def from_environment(cls) -> AppSettings:
        errors: list[str] = []
        environ = os.environ
        hmac_key = _required(environ, _HMAC_KEY_ENV, errors)
        if hmac_key:
            _check_hmac_key(hmac_key, errors)
        identity_database_url = _required_url(
            environ, "ARS_IDENTITY_DATABASE_URL", _RUNTIME_URL_SCHEME, errors
        )
        memory_database_url = _required_url(
            environ, "ARS_MEMORY_DATABASE_URL", _RUNTIME_URL_SCHEME, errors
        )
        mcp_database_url = _required_url(
            environ, "ARS_MCP_DATABASE_URL", _RUNTIME_URL_SCHEME, errors
        )
        identity_migration_database_url = _required_url(
            environ, "ARS_IDENTITY_MIGRATION_DATABASE_URL", _MIGRATION_URL_SCHEME, errors
        )
        memory_migration_database_url = _required_url(
            environ, "ARS_MEMORY_MIGRATION_DATABASE_URL", _MIGRATION_URL_SCHEME, errors
        )
        mcp_migration_database_url = _required_url(
            environ, "ARS_MCP_MIGRATION_DATABASE_URL", _MIGRATION_URL_SCHEME, errors
        )
        database = DatabaseSettings(
            pool_size=_optional_int(environ, "ARS_DB_POOL_SIZE", 5, (1, 100), errors),
            max_overflow=_optional_int(environ, "ARS_DB_MAX_OVERFLOW", 5, (0, 100), errors),
            pool_timeout_seconds=_optional_float(
                environ, "ARS_DB_POOL_TIMEOUT_SECONDS", 30.0, (0.1, 300.0), errors
            ),
            pool_recycle_seconds=_optional_int(
                environ, "ARS_DB_POOL_RECYCLE_SECONDS", 1800, (0, 86400), errors
            ),
        )
        migrations_root = Path(
            _optional_str(environ, "ARS_MIGRATIONS_ROOT", _DEFAULT_MIGRATIONS_ROOT, errors)
        )
        psql_bin = _optional_str(environ, "ARS_PSQL_BIN", _DEFAULT_PSQL_BIN, errors)
        readiness_timeout_seconds = _optional_float(
            environ, "ARS_READINESS_TIMEOUT_SECONDS", 2.0, (0.1, 30.0), errors
        )
        if errors:
            raise ConfigurationError("invalid configuration: " + "; ".join(errors))
        return cls(
            caller_scope_hmac_key=hmac_key.encode("utf-8"),
            identity_database_url=identity_database_url,
            memory_database_url=memory_database_url,
            mcp_database_url=mcp_database_url,
            identity_migration_database_url=identity_migration_database_url,
            memory_migration_database_url=memory_migration_database_url,
            mcp_migration_database_url=mcp_migration_database_url,
            database=database,
            migrations_root=migrations_root,
            psql_bin=psql_bin,
            readiness_timeout_seconds=readiness_timeout_seconds,
        )


def _required(environ: Mapping[str, str], name: str, errors: list[str]) -> str:
    value = environ.get(name)
    if value is None:
        errors.append(f"{name}: missing")
        return ""
    if value == "":
        errors.append(f"{name}: must not be empty")
        return ""
    return value


def _check_hmac_key(key: str, errors: list[str]) -> None:
    if len(key.encode("utf-8")) < _MIN_HMAC_KEY_BYTES:
        errors.append(f"{_HMAC_KEY_ENV}: must be at least {_MIN_HMAC_KEY_BYTES} bytes")


def _required_url(environ: Mapping[str, str], name: str, scheme: str, errors: list[str]) -> str:
    value = _required(environ, name, errors)
    if value and not value.startswith(scheme):
        errors.append(f"{name}: must use the {scheme} scheme")
        return ""
    return value


def _optional_str(environ: Mapping[str, str], name: str, default: str, errors: list[str]) -> str:
    value = environ.get(name)
    if value is None:
        return default
    if value == "":
        errors.append(f"{name}: must not be empty")
        return default
    return value


def _optional_int(
    environ: Mapping[str, str],
    name: str,
    default: int,
    bounds: tuple[int, int],
    errors: list[str],
) -> int:
    raw = environ.get(name)
    if raw is None:
        return default
    if _INTEGER_PATTERN.fullmatch(raw) is None:
        errors.append(f"{name}: must be an integer")
        return default
    value = int(raw)
    minimum, maximum = bounds
    if value < minimum or value > maximum:
        errors.append(f"{name}: must be between {minimum} and {maximum}")
        return default
    return value


def _optional_float(
    environ: Mapping[str, str],
    name: str,
    default: float,
    bounds: tuple[float, float],
    errors: list[str],
) -> float:
    raw = environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        errors.append(f"{name}: must be a number")
        return default
    if not math.isfinite(value):
        errors.append(f"{name}: must be a finite number")
        return default
    minimum, maximum = bounds
    if value < minimum or value > maximum:
        errors.append(f"{name}: must be between {minimum} and {maximum}")
        return default
    return value
