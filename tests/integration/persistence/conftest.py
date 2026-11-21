import os
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from http import HTTPStatus
from http.client import RemoteDisconnected
from pathlib import Path
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import urlopen

import pytest

LOCAL_PASSWORD = "local-only-password"
READY_TIMEOUT_SECONDS = 60


@dataclass(frozen=True)
class ComposeRuntime:
    postgres_port: int
    s3_port: int


@pytest.fixture(scope="session", autouse=True)
def _local_services_bypass_proxy() -> Iterator[None]:
    monkeypatch = pytest.MonkeyPatch()
    try:
        existing = ",".join(
            value for value in (os.environ.get("NO_PROXY"), os.environ.get("no_proxy")) if value
        )
        value = f"{existing},127.0.0.1,localhost" if existing else "127.0.0.1,localhost"
        monkeypatch.setenv("NO_PROXY", value)
        monkeypatch.setenv("no_proxy", value)
        yield
    finally:
        monkeypatch.undo()


def _run_compose(
    project: str,
    compose_file: Path,
    *arguments: str,
    timeout: int = 30,
    input_text: str | None = None,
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
        input=input_text,
        text=True,
        timeout=timeout,
        check=False,
    )


def _failure_message(action: str, result: subprocess.CompletedProcess[str]) -> str:
    return f"{action}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"


def _published_port(project: str, compose_file: Path, service: str, port: int) -> int:
    result = _run_compose(project, compose_file, "port", service, str(port))
    if result.returncode != 0:
        raise RuntimeError(_failure_message(f"Unable to discover {service} port", result))
    address = result.stdout.strip().splitlines()[-1]
    return int(address.rsplit(":", maxsplit=1)[1])


def _wait_until_ready(project: str, compose_file: Path, s3_endpoint: str) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while True:
        postgres = _run_compose(
            project,
            compose_file,
            "exec",
            "-T",
            "postgres",
            "psql",
            "--no-psqlrc",
            "--dbname",
            f"postgresql://ars_admin:{LOCAL_PASSWORD}@postgres:5432/ars_persistence",
            "--command",
            "SELECT 1",
            timeout=5,
        )
        minio = _run_compose(
            project,
            compose_file,
            "exec",
            "-T",
            "minio",
            "curl",
            "--fail",
            "--silent",
            "http://localhost:9000/minio/health/ready",
            timeout=5,
        )
        try:
            with urlopen(f"{s3_endpoint}/minio/health/ready", timeout=2) as response:
                s3_ready = response.status == HTTPStatus.OK
        except (RemoteDisconnected, URLError, TimeoutError):
            s3_ready = False
        if postgres.returncode == 0 and minio.returncode == 0 and s3_ready:
            return
        if time.monotonic() >= deadline:
            message = _failure_message("PostgreSQL did not become ready", postgres)
            minio_message = _failure_message("MinIO health check failed", minio)
            raise RuntimeError(f"{message}\n{minio_message}\nS3 port ready: {s3_ready}")
        time.sleep(0.5)


@pytest.fixture(scope="session")
def compose_project() -> str:
    return f"ars-f04-{os.getpid()}-{uuid.uuid4().hex}"


@pytest.fixture(scope="session")
def compose_file() -> Path:
    return Path(__file__).resolve().parents[3] / "deploy" / "compose" / "compose.yml"


@pytest.fixture(scope="session", autouse=True)
def _compose_runtime(
    compose_project: str,
    compose_file: Path,
    _local_services_bypass_proxy: None,
) -> Iterator[ComposeRuntime]:
    try:
        started = _run_compose(compose_project, compose_file, "up", "--detach", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(_failure_message("Unable to start persistence services", started))
        postgres_port = _published_port(compose_project, compose_file, "postgres", 5432)
        s3_port = _published_port(compose_project, compose_file, "minio", 9000)
        _wait_until_ready(compose_project, compose_file, f"http://127.0.0.1:{s3_port}")
        yield ComposeRuntime(postgres_port=postgres_port, s3_port=s3_port)
    finally:
        stopped = _run_compose(
            compose_project,
            compose_file,
            "down",
            "--volumes",
            timeout=60,
        )
        if stopped.returncode != 0:
            raise RuntimeError(_failure_message("Unable to remove persistence services", stopped))


@pytest.fixture(scope="session")
def psql(
    compose_project: str,
    compose_file: Path,
    _compose_runtime: ComposeRuntime,
) -> Callable[..., subprocess.CompletedProcess[str]]:
    def run(
        sql: str,
        *,
        user: str = "ars_admin",
        database: str = "ars_persistence",
        variables: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        credentials = f"{quote(user, safe='')}:{quote(LOCAL_PASSWORD, safe='')}"
        database_url = f"postgresql://{credentials}@postgres:5432/{quote(database, safe='')}"
        variable_arguments = [f"--set={name}={value}" for name, value in (variables or {}).items()]
        return _run_compose(
            compose_project,
            compose_file,
            "exec",
            "-T",
            "postgres",
            "psql",
            "--no-psqlrc",
            "--tuples-only",
            "--no-align",
            "--set=ON_ERROR_STOP=1",
            "--set=VERBOSITY=verbose",
            *variable_arguments,
            "--dbname",
            database_url,
            input_text=sql,
        )

    return run


@pytest.fixture(scope="session")
def s3_endpoint(_compose_runtime: ComposeRuntime) -> str:
    return f"http://127.0.0.1:{_compose_runtime.s3_port}"


@pytest.fixture(scope="session")
def s3_access_key() -> str:
    return "ars_minio"


@pytest.fixture(scope="session")
def s3_secret_key() -> str:
    return LOCAL_PASSWORD


@pytest.fixture(scope="session")
def s3_bucket(compose_project: str) -> str:
    return compose_project
