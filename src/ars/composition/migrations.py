"""启动期 expand 迁移适配：校验布局后复用既有 migrations._runner，仅执行 expand。"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from ars.settings import AppSettings, MigrationTarget

_MIGRATIONS_DIRNAME = "migrations"
_RUNNER_MODULE = "migrations._runner"
_TIMEOUT_SECONDS = 120
_MAX_DETAIL_CHARS = 2000


class MigrationBootstrapError(Exception):
    """启动期 expand 迁移无法安全执行；消息不包含数据库 URL 或密码。"""


def run_expand_migrations(settings: AppSettings) -> tuple[str, ...]:
    root = settings.migrations_root
    targets = settings.migration_targets
    _validate_layout(root, targets)
    psql_command = (_resolve_psql(settings.psql_bin),)
    lines: list[str] = []
    for target in targets:
        lines.extend(_run_target(target, root, psql_command))
    return tuple(lines)


def _validate_layout(root: Path, targets: tuple[MigrationTarget, ...]) -> None:
    if root.name != _MIGRATIONS_DIRNAME:
        raise MigrationBootstrapError(f"migrations root must be named 'migrations': {root}")
    if not root.is_dir():
        raise MigrationBootstrapError(f"migrations root does not exist: {root}")
    entrypoint = root / "_runner" / "__main__.py"
    if not entrypoint.is_file():
        raise MigrationBootstrapError(f"migration runner entrypoint is missing: {entrypoint}")
    for target in targets:
        directory = root / target.domain
        if not directory.is_dir():
            raise MigrationBootstrapError(
                f"migration directory for domain {target.domain} is missing: {directory}"
            )


def _resolve_psql(psql_bin: str) -> str:
    executable = shutil.which(psql_bin)
    if executable is None:
        raise MigrationBootstrapError(f"psql executable is not available: {psql_bin}")
    return executable


def _run_target(target: MigrationTarget, root: Path, psql_command: tuple[str, ...]) -> list[str]:
    command = [sys.executable, "-m", _RUNNER_MODULE]
    command += ["--domain", target.domain, "--directory", str(root / target.domain)]
    command += ["--phase", "expand", "--database-url", target.database_url, "--"]
    command.extend(psql_command)
    try:
        result = subprocess.run(
            command,
            cwd=root.parent,
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        message = f"expand migrations for {target.domain} timed out after {_TIMEOUT_SECONDS}s"
        detail = _redacted_detail(stderr, target.database_url)
        raise MigrationBootstrapError(f"{message}: {detail}" if detail else message) from exc
    except OSError as exc:
        message = f"cannot run expand migrations for {target.domain}"
        detail = _redacted_detail(str(exc), target.database_url)
        raise MigrationBootstrapError(f"{message}: {detail}" if detail else message) from exc
    if result.returncode != 0:
        message = f"expand migrations for {target.domain} failed with exit code {result.returncode}"
        detail = _redacted_detail(result.stderr, target.database_url)
        raise MigrationBootstrapError(f"{message}: {detail}" if detail else message)
    return result.stdout.splitlines()


def _redacted_detail(detail: str, database_url: str) -> str:
    redacted = detail.replace(database_url, "<redacted database url>").strip()
    if len(redacted) > _MAX_DETAIL_CHARS:
        return redacted[:_MAX_DETAIL_CHARS] + "[truncated]"
    return redacted
