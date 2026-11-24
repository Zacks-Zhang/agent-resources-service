from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from http import HTTPStatus
from pathlib import Path
from typing import Any, cast

import pytest

from ars.domains.mcp.protocol.raw_accept import AcceptError, parse_accept
from ars.domains.mcp.protocol.raw_headers import RawProtocolError, validate_http_request

ROOT = Path(__file__).resolve().parents[3]
TASKS_SPEC_DIGEST = "5fc22b9b5ff248703927c69855f751a061c2d6170f4dc3923204452f859f91a5"
HEADER_MISMATCH_CODE = -32020
TASKS_SPEC_PATH = "specification/2026-07-28/tasks.md"
TASKS_COMMIT = "cc9aaac1047a9440b07486e38f37060bbebeef4c"
TASKS_SPEC_URL = (
    "https://raw.githubusercontent.com/modelcontextprotocol/ext-tasks/"
    f"{TASKS_COMMIT}/{TASKS_SPEC_PATH}"
)

REQUEST = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "server/discover",
    "params": {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    },
}
REQUEST_HEADERS = {
    "MCP-Protocol-Version": "2026-07-28",
    "Mcp-Method": "server/discover",
}


def test_accept_parser_is_independent_from_protocol_error() -> None:
    assert parse_accept("application/json, text/event-stream") == {
        "application/json": 1.0,
        "text/event-stream": 1.0,
    }

    with pytest.raises(AcceptError) as caught:
        parse_accept("application/json")
    assert not isinstance(caught.value, RawProtocolError)

    with pytest.raises(AcceptError, match="must be a string"):
        parse_accept(cast(Any, None))
    with pytest.raises(AcceptError, match="duplicate supported media range"):
        parse_accept("application/json; q=0, application/json; q=1, text/event-stream")


def test_raw_accept_and_capabilities_import_without_generated_or_pydantic() -> None:
    code = """
import sys
from ars.domains.mcp.protocol import raw_accept, raw_capabilities
assert 'pydantic' not in sys.modules
assert not any(name.startswith('ars.domains.mcp.protocol.generated') for name in sys.modules)
print(raw_accept.parse_accept('application/json, text/event-stream'))
print(raw_capabilities.validate_client_capabilities({}))
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "accept",
    [
        "application/json, text/event-stream",
        "text/event-stream; q=0.7, application/json; q=0.9",
        "APPLICATION/JSON ; q=0.4, TEXT/EVENT-STREAM ; retry=1000 ; q=0.8",
        'application/json; profile="widget,v1"; q=0.8, text/event-stream; q=0.7',
        "text/event-stream, application/json; charset=utf-8; q=0.25",
    ],
)
def test_accept_allows_json_and_sse_with_parameters_and_quality(accept: str) -> None:
    binding = validate_http_request(REQUEST, REQUEST_HEADERS | {"Accept": accept})

    assert binding.method == "server/discover"
    assert binding.path == "/mcp"


@pytest.mark.parametrize(
    "accept",
    [
        None,
        "application/json",
        "text/event-stream",
        "application/xml, application/json",
        "*/json, application/json, text/event-stream",
        "application/json; profile=a; profile=b, text/event-stream",
        "application/json, text/event-stream; q=0",
        "application/json; q=0.0, text/event-stream; q=0.5",
        "application/json; q=0.5, text/event-stream; q=0.000",
        "application/json, text/event-stream; q=bogus",
        "application/json, text/event-stream; q=-0.1",
        "application/json, text/event-stream; q=1.1",
        "application/json,, text/event-stream",
        'application/json, text/event-stream; profile="unterminated',
    ],
)
def test_accept_rejects_missing_single_malformed_or_excluded_media(accept: str | None) -> None:
    headers = dict(REQUEST_HEADERS)
    if accept is not None:
        headers["Accept"] = accept

    with pytest.raises(RawProtocolError) as caught:
        validate_http_request(REQUEST, headers)

    assert caught.value.http_status == HTTPStatus.BAD_REQUEST
    assert caught.value.code == HEADER_MISMATCH_CODE
    assert caught.value.identity == "HeaderMismatch"


@pytest.mark.parametrize(
    ("accept", "reason"),
    [
        ("*/json, application/json, text/event-stream", "malformed wildcard media type"),
        (
            "application/json; profile=a; profile=b, text/event-stream",
            "duplicate parameter",
        ),
    ],
)
def test_accept_rejects_malformed_wildcard_and_duplicate_non_quality_parameter(
    accept: str, reason: str
) -> None:
    with pytest.raises(RawProtocolError) as caught:
        validate_http_request(REQUEST, REQUEST_HEADERS | {"Accept": accept})

    assert caught.value.http_status == HTTPStatus.BAD_REQUEST
    assert caught.value.code == HEADER_MISMATCH_CODE
    assert caught.value.identity == "HeaderMismatch"
    assert reason in str(caught.value)


def _copy_generator_repository(tmp_path: Path) -> Path:
    repository = tmp_path / "repository"
    (repository / "scripts").mkdir(parents=True)
    shutil.copy2(
        ROOT / "scripts/generate_mcp_types.py",
        repository / "scripts/generate_mcp_types.py",
    )
    shutil.copytree(
        ROOT / "contracts/mcp/2026-07-28",
        repository / "contracts/mcp/2026-07-28",
    )
    shutil.copytree(
        ROOT / "src/ars/domains/mcp/protocol/generated",
        repository / "src/ars/domains/mcp/protocol/generated",
    )
    return repository


def _run_generator(repository: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(repository / "scripts/generate_mcp_types.py"), *arguments],
        cwd=repository,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _mutate_zero_digest(repository: Path) -> None:
    sources_path = repository / "contracts/mcp/2026-07-28/sources.json"
    sources = json.loads(sources_path.read_text(encoding="utf-8"))
    sources["tasks"]["specification"]["sha256"] = "0" * 64
    sources_path.write_text(json.dumps(sources, ensure_ascii=False, indent=2) + "\n")


def _mutate_wrong_path(repository: Path) -> None:
    sources_path = repository / "contracts/mcp/2026-07-28/sources.json"
    sources = json.loads(sources_path.read_text(encoding="utf-8"))
    sources["tasks"]["specification"]["path"] = "tasks/not-the-frozen-specification.md"
    sources_path.write_text(json.dumps(sources, ensure_ascii=False, indent=2) + "\n")


def _mutate_wrong_url(repository: Path) -> None:
    sources_path = repository / "contracts/mcp/2026-07-28/sources.json"
    sources = json.loads(sources_path.read_text(encoding="utf-8"))
    sources["tasks"]["specification"]["rawUrl"] = TASKS_SPEC_URL.replace(TASKS_COMMIT, "a" * 40)
    sources_path.write_text(json.dumps(sources, ensure_ascii=False, indent=2) + "\n")


def _mutate_local_specification(repository: Path) -> None:
    path = repository / "contracts/mcp/2026-07-28/tasks/specification.md"
    path.write_bytes(path.read_bytes() + b"\n")


def _mutate_frozen_pin(repository: Path) -> None:
    generator_path = repository / "scripts/generate_mcp_types.py"
    source = generator_path.read_text(encoding="utf-8")
    assert source.count(TASKS_SPEC_DIGEST) == 1
    generator_path.write_text(source.replace(TASKS_SPEC_DIGEST, "a" * 64), encoding="utf-8")


@pytest.mark.parametrize(
    "mutate",
    [
        _mutate_zero_digest,
        _mutate_wrong_path,
        _mutate_wrong_url,
        _mutate_local_specification,
        _mutate_frozen_pin,
    ],
    ids=["zero_digest", "wrong_path", "wrong_url", "local_digest", "frozen_pin"],
)
@pytest.mark.parametrize("mode", [[], ["--check"]], ids=["generate", "check"])
def test_tasks_specification_freeze_fails_closed(
    tmp_path: Path, mutate: Callable[[Path], None], mode: list[str]
) -> None:
    repository = _copy_generator_repository(tmp_path)
    mutate(repository)

    result = _run_generator(repository, *mode)

    assert result.returncode != 0
    output = result.stdout + result.stderr
    assert "tasks/specification" in output
    assert "digest" in output or "path" in output or "URL" in output
