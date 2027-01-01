"""Unit tests for the composition database pools and expand migration adapter."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from ars.composition import MigrationBootstrapError, create_pools, run_expand_migrations
from ars.composition import database as database_module
from ars.composition import migrations as migrations_module
from ars.settings import AppSettings, DatabaseSettings

_DOMAINS = ("identity", "memory", "mcp")
_URLS = {d: f"postgresql://{d}_migrator:unit-secret-pw@db:5432/ars" for d in _DOMAINS}
_PSQL = "/usr/bin/psql"


class _FakeEngine:
    def __init__(self, *, fail_on_dispose: bool = False) -> None:
        self.disposed = 0
        self.fail_on_dispose = fail_on_dispose

    async def dispose(self) -> None:
        self.disposed += 1
        if self.fail_on_dispose:
            raise RuntimeError("dispose failed")


def _settings(root: Path) -> AppSettings:
    return AppSettings(
        caller_scope_hmac_key=b"unit-hmac-key-0123456789abcdefghijkl",
        identity_database_url="postgresql+asyncpg://identity_app:unit-pw@127.0.0.1:5432/ars",
        memory_database_url="postgresql+asyncpg://memory_app:unit-pw@127.0.0.1:5432/ars",
        mcp_database_url="postgresql+asyncpg://mcp_app:unit-pw@127.0.0.1:5432/ars",
        identity_migration_database_url=_URLS["identity"],
        memory_migration_database_url=_URLS["memory"],
        mcp_migration_database_url=_URLS["mcp"],
        database=DatabaseSettings(5, 5, 30.0, 1800),
        migrations_root=root,
        psql_bin="psql",
        readiness_timeout_seconds=2.0,
    )


def _layout(tmp_path: Path, domains: tuple[str, ...] = _DOMAINS, *, runner: bool = True) -> Path:
    root = tmp_path / "migrations"
    root.mkdir()
    if runner:
        (root / "_runner").mkdir()
        (root / "_runner" / "__main__.py").write_text("", encoding="utf-8")
    for domain in domains:
        (root / domain).mkdir()
    return root


def _done(command: list[str], code: int = 0, *, stdout: str = "", stderr: str = "") -> Any:
    return subprocess.CompletedProcess(command, code, stdout=stdout, stderr=stderr)


def _patch_run(monkeypatch: pytest.MonkeyPatch, respond: Any) -> list[Any]:
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(command: list[str], **kwargs: Any) -> Any:
        calls.append((command, kwargs))
        return respond(command)

    monkeypatch.setattr(migrations_module.subprocess, "run", fake_run)
    return calls


def _forbid(command: list[str]) -> Any:
    raise AssertionError(f"runner must not be invoked: {command}")


def _respond(command: list[str]) -> Any:
    domain = command[command.index("--domain") + 1]
    return _done(command, stdout=f"{domain}: expand revision 1 applied\n")


def test_runner_targets_order_and_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _layout(tmp_path)
    monkeypatch.setattr(migrations_module.shutil, "which", lambda name: _PSQL)
    calls = _patch_run(monkeypatch, _respond)
    outputs = run_expand_migrations(_settings(root))
    assert outputs == tuple(f"{domain}: expand revision 1 applied" for domain in _DOMAINS)
    assert [command[command.index("--domain") + 1] for command, _ in calls] == list(_DOMAINS)
    for command, kwargs in calls:
        domain = command[command.index("--domain") + 1]
        assert " ".join(command) == (
            f"{sys.executable} -m migrations._runner --domain {domain} "
            f"--directory {root / domain} --phase expand --database-url {_URLS[domain]} -- {_PSQL}"
        )
        assert kwargs == {
            "cwd": root.parent,
            "capture_output": True,
            "text": True,
            "timeout": 120,
            "check": False,
        }


@pytest.mark.parametrize(
    ("make_root", "which", "expected"),
    [
        (lambda tmp: _layout(tmp).rename(tmp / "migrations_copy"), _PSQL, "must be named"),
        (lambda tmp: tmp / "migrations", _PSQL, "does not exist"),
        (lambda tmp: _layout(tmp, runner=False), _PSQL, "_runner/__main__.py"),
        (lambda tmp: _layout(tmp, ("identity", "memory")), _PSQL, "domain mcp is missing"),
        (_layout, None, "psql executable is not available: psql"),
    ],
)
def test_reject_invalid_layout_and_missing_psql(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, make_root: Any, which: Any, expected: str
) -> None:
    _patch_run(monkeypatch, _forbid)
    monkeypatch.setattr(migrations_module.shutil, "which", lambda name: which)
    with pytest.raises(MigrationBootstrapError, match=expected):
        run_expand_migrations(_settings(make_root(tmp_path)))


def test_failed_stderr_is_redacted_truncated_and_reports_exit_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = _layout(tmp_path)
    monkeypatch.setattr(migrations_module.shutil, "which", lambda name: _PSQL)
    database_url = _URLS["identity"]
    long_detail = f"failure for {database_url} " + "x" * 5000
    calls = _patch_run(monkeypatch, lambda command: _done(command, 1, stderr=long_detail))
    with pytest.raises(MigrationBootstrapError) as caught:
        run_expand_migrations(_settings(root))
    message = str(caught.value)
    assert message.startswith("expand migrations for identity failed with exit code 1: ")
    assert database_url not in message and "unit-secret-pw" not in message
    assert "<redacted database url>" in message
    assert message.endswith("[truncated]") and "x" * 2100 not in message
    assert len(calls) == 1
    _patch_run(monkeypatch, lambda command: _done(command, 2))
    with pytest.raises(MigrationBootstrapError) as caught:
        run_expand_migrations(_settings(root))
    assert str(caught.value) == "expand migrations for identity failed with exit code 2"


def test_subprocess_failures_are_wrapped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _layout(tmp_path)
    monkeypatch.setattr(migrations_module.shutil, "which", lambda name: _PSQL)
    cases = (
        (
            subprocess.TimeoutExpired("cmd", 120, stderr="psql still waiting"),
            "expand migrations for identity timed out after 120s: psql still waiting",
        ),
        (
            subprocess.TimeoutExpired("cmd", 120),
            "expand migrations for identity timed out after 120s",
        ),
        (
            OSError("cannot execute runner"),
            "cannot run expand migrations for identity: cannot execute runner",
        ),
    )
    for error, expected in cases:

        def raise_error(command: list[str], error: BaseException = error) -> Any:
            raise error

        _patch_run(monkeypatch, raise_error)
        with pytest.raises(MigrationBootstrapError) as caught:
            run_expand_migrations(_settings(root))
        assert str(caught.value) == expected


def test_create_pools_passes_configuration_and_aclose_is_idempotent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engines: list[tuple[str, dict[str, Any], _FakeEngine]] = []
    factories: list[tuple[Any, bool]] = []

    def fake_engine(url: str, **kwargs: Any) -> Any:
        engine = _FakeEngine()
        engines.append((url, kwargs, engine))
        return engine

    def fake_sessionmaker(engine: Any, *, expire_on_commit: bool) -> Any:
        factories.append((engine, expire_on_commit))
        return object()

    monkeypatch.setattr(database_module, "create_async_engine", fake_engine)
    monkeypatch.setattr(database_module, "async_sessionmaker", fake_sessionmaker)
    settings = _settings(_layout(tmp_path))
    pools = create_pools(settings)
    assert [url for url, _, _ in engines] == [
        settings.identity_database_url,
        settings.memory_database_url,
        settings.mcp_database_url,
    ]
    for _, kwargs, _ in engines:
        assert kwargs == {
            "pool_size": 5,
            "max_overflow": 5,
            "pool_timeout": 30.0,
            "pool_recycle": 1800,
            "pool_pre_ping": True,
        }
    assert [expire for _, expire in factories] == [False] * 3
    assert [pool.domain for pool in (pools.identity, pools.memory, pools.mcp)] == list(_DOMAINS)
    assert [pool.engine for pool in (pools.identity, pools.memory, pools.mcp)] == [
        engine for _, _, engine in engines
    ]
    assert pools.closed is False
    asyncio.run(pools.aclose())
    asyncio.run(pools.aclose())
    assert [engine.disposed for _, _, engine in engines] == [1, 1, 1]
    assert pools.closed is True
    assert all(pool.closed for pool in (pools.identity, pools.memory, pools.mcp))


def test_aclose_propagates_errors_and_can_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engines = [_FakeEngine(fail_on_dispose=True), _FakeEngine(), _FakeEngine()]
    it = iter(engines)
    monkeypatch.setattr(database_module, "create_async_engine", lambda url, **kw: next(it))
    monkeypatch.setattr(database_module, "async_sessionmaker", lambda engine, **kw: object())
    pools = create_pools(_settings(_layout(tmp_path)))
    with pytest.raises(RuntimeError, match="dispose failed"):
        asyncio.run(pools.aclose())
    assert pools.identity.closed is False
    assert pools.closed is False
    assert engines[1].disposed == 0
    engines[0].fail_on_dispose = False
    asyncio.run(pools.aclose())
    assert [engine.disposed for engine in engines] == [2, 1, 1]
    assert pools.closed is True
