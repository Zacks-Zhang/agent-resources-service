"""Gherkin acceptance for features/appwire/bootstrap.feature with real PostgreSQL."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from integration.app.runtime import AppwirePostgres, fetch_migration_history
from pytest_bdd import given, parsers, scenarios, then, when
from sqlalchemy import text

from ars.composition import MigrationBootstrapError, create_pools, run_expand_migrations
from ars.settings import AppSettings

Settings = Callable[..., AppSettings]
Pg = AppwirePostgres
Bag = dict[str, Any]
BootstrapError = MigrationBootstrapError
_DOMAINS = ("identity", "memory", "mcp")
_REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
_WRONG_PASSWORD = "appwire-s2-wrong-password-must-not-leak"


def _expected_lines(state: str) -> list[str]:
    lines: list[str] = []
    for domain in _DOMAINS:
        directory = _REPOSITORY_ROOT / "migrations" / domain
        numbers = sorted(int(p.name.split("_", 1)[0]) for p in directory.glob("*.expand.sql"))
        lines.extend(f"{domain}: expand revision {number} {state}" for number in numbers)
    return lines


@pytest.fixture
def overrides() -> Bag:
    return {}


@pytest.fixture
def history() -> Bag:
    return {}


@given("a PostgreSQL server with identity, memory and mcp migration targets")
def postgres_server(appwire_postgres: Pg) -> None:
    assert appwire_postgres.port > 0


@when("the application expand migrations run for the first time", target_fixture="first_outputs")
def first_expand(appwire_settings: Settings) -> tuple[str, ...]:
    return run_expand_migrations(appwire_settings())


@then("every expand revision is reported as applied and recorded in domain history")
def applied_and_recorded(
    first_outputs: tuple[str, ...], appwire_postgres: Pg, history: Bag
) -> None:
    expected = _expected_lines("applied")
    assert list(first_outputs) == expected
    for domain in _DOMAINS:
        rows = fetch_migration_history(appwire_postgres.port, domain)
        revisions = [line.split()[3] for line in expected if line.startswith(domain)]
        assert [rev for phase, rev, _ in rows if phase == "expand"] == revisions
        assert all(phase == "expand" for phase, _, _ in rows)
        history[domain] = rows


@when("the application expand migrations run again", target_fixture="second_outputs")
def rerun_expand(appwire_settings: Settings) -> tuple[str, ...]:
    return run_expand_migrations(appwire_settings())


@then("every expand revision is reported as already applied without new history rows")
def replayed_without_new_rows(
    second_outputs: tuple[str, ...], appwire_postgres: Pg, history: Bag
) -> None:
    assert list(second_outputs) == _expected_lines("already applied")
    for domain in _DOMAINS:
        assert fetch_migration_history(appwire_postgres.port, domain) == history[domain]


@when("the composition creates the domain connection pools", target_fixture="pools")
def create_domain_pools(appwire_settings: Settings) -> Any:
    return create_pools(appwire_settings())


@then("each domain pool connects as its own application role and closes idempotently")
def pools_connect_and_close(pools: Any) -> None:
    async def check() -> None:
        roles = (("identity", "identity_app"), ("memory", "memory_app"), ("mcp", "mcp_app"))
        for domain, role in roles:
            pool = getattr(pools, domain)
            async with pool.factory() as session:
                assert (await session.execute(text("SELECT current_user"))).scalar_one() == role
                assert (await session.execute(text("SELECT 1"))).scalar_one() == 1
        assert pools.closed is False
        await pools.aclose()
        assert pools.closed is True
        assert pools.identity.closed and pools.memory.closed and pools.mcp.closed
        await pools.aclose()
        assert pools.closed is True

    asyncio.run(check())


@when("the identity expand migrations use a wrong password", target_fixture="password_error")
def wrong_password(appwire_settings: Settings, appwire_postgres: Pg) -> BootstrapError:
    wrong_url = appwire_postgres.migration_url("identity", password=_WRONG_PASSWORD)
    settings = appwire_settings(identity_migration_database_url=wrong_url)
    with pytest.raises(MigrationBootstrapError) as caught:
        run_expand_migrations(settings)
    return caught.value


@then("the bootstrap error names the identity domain and revision without leaking secrets")
def error_names_domain_without_leaking(password_error: BootstrapError) -> None:
    message = str(password_error)
    assert "identity" in message
    assert "revision 1" in message
    assert "0001_identity_primary.expand.sql" in message
    assert _WRONG_PASSWORD not in message
    assert "local-only-password" not in message


@given("a temporary migrations root whose identity migration SQL fails")
def failing_root(tmp_path: Path, overrides: Bag) -> None:
    root = tmp_path / "migrations"
    shutil.copytree(_REPOSITORY_ROOT / "migrations" / "_runner", root / "_runner")
    for domain in _DOMAINS:
        (root / domain).mkdir()
    (root / "identity" / "0008_failing.expand.sql").write_text(
        "SELECT 1 FROM ars_appwire_s2_missing_table;\n", encoding="utf-8"
    )
    overrides["migrations_root"] = root


@then("the expand migrations fail naming identity, revision 8 and the failed migration")
def failing_sql_is_rejected(appwire_settings: Settings, overrides: Bag) -> None:
    with pytest.raises(MigrationBootstrapError) as caught:
        run_expand_migrations(appwire_settings(**overrides))
    message = str(caught.value)
    assert "identity" in message
    assert "revision 8" in message
    assert "exit code 1" in message
    assert "0008_failing.expand.sql" in message
    assert "ars_appwire_s2_missing_table" in message


@given("application settings without an executable psql binary")
def missing_psql(tmp_path: Path, overrides: Bag) -> None:
    overrides["psql_bin"] = str(tmp_path / "missing-psql")


@given("application settings whose migrations root is not named migrations")
def invalid_root(tmp_path: Path, overrides: Bag) -> None:
    root = tmp_path / "not_migrations"
    root.mkdir()
    overrides["migrations_root"] = root


@given("application settings whose migrations root lacks the memory directory")
def missing_memory_directory(tmp_path: Path, overrides: Bag) -> None:
    root = tmp_path / "migrations"
    (root / "_runner").mkdir(parents=True)
    (root / "_runner" / "__main__.py").write_text("", encoding="utf-8")
    for domain in ("identity", "mcp"):
        (root / domain).mkdir()
    overrides["migrations_root"] = root


@then(parsers.parse('the expand migrations are rejected with "{fragment}"'))
def expand_is_rejected(appwire_settings: Settings, overrides: Bag, fragment: str) -> None:
    with pytest.raises(MigrationBootstrapError) as caught:
        run_expand_migrations(appwire_settings(**overrides))
    assert fragment in str(caught.value)


scenarios("../../../features/appwire/bootstrap.feature")
