from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import scan_codes
from ars.domains.skill.scan_engine import ScanLimits
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/tar_stream_limits.feature")

SUBJECT = "sha256:" + "c" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
ZERO_BLOCK = b"\0" * 512


def _bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


def _header(
    name: str | bytes,
    *,
    kind: bytes = b"0",
    link: str = "",
    size: int = 0,
    mode: int = 0o644,
    checksum_delta: int = 0,
) -> bytes:
    block = bytearray(512)
    raw_name = _bytes(name)
    block[: len(raw_name)] = raw_name
    block[100:108] = f"{mode:07o}\0".encode("ascii")
    block[108:116] = b"0000000\0"
    block[116:124] = b"0000000\0"
    block[124:136] = f"{size:011o}\0".encode("ascii")
    block[136:148] = b"00000000000\0"
    block[148:156] = b"        "
    block[156:157] = kind
    raw_link = _bytes(link)
    block[157 : 157 + len(raw_link)] = raw_link
    block[257:263] = b"ustar\0"
    block[263:265] = b"00"
    checksum = sum(block) + checksum_delta
    block[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    return bytes(block)


def _member(
    name: str | bytes,
    data: bytes = b"",
    *,
    kind: bytes = b"0",
    link: str = "",
    size: int | None = None,
    mode: int = 0o644,
    checksum_delta: int = 0,
) -> bytes:
    declared = len(data) if size is None else size
    header = _header(
        name,
        kind=kind,
        link=link,
        size=declared,
        mode=mode,
        checksum_delta=checksum_delta,
    )
    padding = b"\0" * ((-len(data)) % 512)
    return header + data + padding


def _tar(*members: bytes, tail: bytes = b"") -> bytes:
    return b"".join(members) + ZERO_BLOCK * 2 + tail


class _CountingStream:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.requests: list[int] = []

    def read(self, size: int) -> bytes:
        self.requests.append(size)
        chunk = self._data[:size]
        self._data = self._data[size:]
        return chunk

    @property
    def consumed(self) -> int:
        return sum(self.requests)


def _scan(data: bytes, **limits: int) -> Any:
    from ars.domains.skill.scan_tar_stream import scan_tar_stream

    configured = ScanLimits(
        limits.get("max_files", 4096),
        limits.get("max_file_bytes", 4 * 1024 * 1024),
        limits.get("max_total_bytes", 32 * 1024 * 1024),
    )
    return scan_tar_stream(SUBJECT, _CountingStream(data), limits=configured)


@pytest.fixture
def state() -> dict[str, Any]:
    return {}


@given("TAR archives containing supported files, directories, and safe hardlinks")
def safe_archives(state: dict[str, Any]) -> None:
    data = _tar(
        _member("scripts/", kind=b"5", mode=0o755),
        _member("SKILL.md", VALID_SKILL),
        _member("references/", kind=b"5", mode=0o755),
        _member("references/guide.md", b"guide\n"),
        _member(
            "references/guide-link.md",
            kind=b"1",
            link="references/guide.md",
        ),
    )
    state["archives"] = (data,)


@when("each archive is scanned repeatedly")
def scan_repeatedly(state: dict[str, Any]) -> None:
    state["results"] = tuple((_scan(data), _scan(data)) for data in state["archives"])


@then("each scan passes with the same stable result digest")
def stable_passes(state: dict[str, Any]) -> None:
    for first, second in state["results"]:
        assert first == second
        assert first.digest == second.digest
        assert first.state is ScanState.PASSED
        assert first.findings == () and first.error is None


@given("counting streams that cross each TAR resource budget")
def budget_streams(state: dict[str, Any]) -> None:
    first = _member("SKILL.md", VALID_SKILL)
    file_too_large = _tar(
        first,
        _member("large.txt", b"x" * (len(VALID_SKILL) + 5)),
    )
    too_many = _tar(first, _member("extra.txt", b"x"))
    state["budgets"] = (
        (
            _CountingStream(file_too_large),
            ScanLimits(10, len(VALID_SKILL), 100000),
            len(first) + 512,
        ),
        (_CountingStream(too_many), ScanLimits(1, 10000, 100000), len(first) + 512),
        (
            _CountingStream(_tar(first, _member("extra.txt", b"x"))),
            ScanLimits(10, 10000, len(first) + 5),
            len(first) + 1,
        ),
    )


@when("the bounded TAR scans encounter each budget")
def scan_budgets(state: dict[str, Any]) -> None:
    from ars.domains.skill.scan_tar_stream import scan_tar_stream

    streams = state["budgets"]
    state["budget_results"] = tuple(
        (scan_tar_stream(SUBJECT, stream, limits=limits), stream, consumed)
        for stream, limits, consumed in streams
    )


@then("the matching resource code is returned and no later bytes are read")
def bounded_results(state: dict[str, Any]) -> None:
    expected = (
        (scan_codes.CODE_FILE_TOO_LARGE, "large.txt"),
        (scan_codes.CODE_TOO_MANY_FILES, None),
        (scan_codes.CODE_TOTAL_TOO_LARGE, None),
    )
    results = state["budget_results"]
    for (result, stream, consumed), (code, path) in zip(results, expected, strict=True):
        assert result.state is ScanState.FAILED
        assert tuple(finding.code for finding in result.findings) == (code,)
        assert result.findings[0].path == path
        assert stream.consumed == consumed
        assert stream.requests and all(0 < request <= 512 for request in stream.requests)


@given("TAR streams with unsupported extensions, checksum damage, truncation, and trailing bytes")
def damaged_streams(state: dict[str, Any]) -> None:
    extensions = tuple(
        (_CountingStream(_tar(_member("extension", b"payload", kind=kind))), kind)
        for kind in (b"x", b"g", b"X", b"L", b"K", b"S", b"Z")
    )
    padding = bytearray(_member("SKILL.md", b"x"))
    padding[513] = 1
    damaged = (
        _header("SKILL.md", size=1, checksum_delta=1) + b"x",
        _header("SKILL.md", size=2048) + b"x" * 600,
        _tar(_member("SKILL.md", b"x"), tail=b"junk"),
        _tar(bytes(padding)),
        _tar(_member("SKILL.md", b"x", mode=0o040755)),
        _tar(_member("directory/", b"x", kind=b"5", mode=0o755)),
    )
    state["extensions"] = extensions
    state["damaged"] = damaged


@when("the damaged stream is scanned")
def scan_damaged(state: dict[str, Any]) -> None:
    from ars.domains.skill.scan_tar_stream import scan_tar_stream

    state["extension_results"] = tuple(
        (scan_tar_stream(SUBJECT, stream), stream, kind) for stream, kind in state["extensions"]
    )
    state["damaged_results"] = tuple(_scan(data) for data in state["damaged"])


@then("archive_invalid is returned without trusting the declared payload")
def damaged_results(state: dict[str, Any]) -> None:
    for result, stream, _kind in state["extension_results"]:
        assert result.state is ScanState.FAILED
        assert tuple(finding.code for finding in result.findings) == (
            scan_codes.CODE_ARCHIVE_INVALID,
        )
        assert stream.consumed == 512
        assert stream.requests == [512]
    for result in state["damaged_results"]:
        assert result.state is ScanState.FAILED
        assert tuple(finding.code for finding in result.findings) == (
            scan_codes.CODE_ARCHIVE_INVALID,
        )


@given("TAR streams with escaping aliases, duplicate paths, and invalid hardlink targets")
def unsafe_archives(state: dict[str, Any]) -> None:
    cases = (
        (_tar(_member("/escape.txt", b"x")), scan_codes.CODE_ZIP_SLIP),
        (_tar(_member("../escape.txt", b"x")), scan_codes.CODE_ZIP_SLIP),
        (_tar(_member("./alias.txt", b"x")), scan_codes.CODE_ARCHIVE_INVALID),
        (_tar(_member("dir//file.txt", b"x")), scan_codes.CODE_ARCHIVE_INVALID),
        (_tar(_member("dir\\file.txt", b"x")), scan_codes.CODE_ARCHIVE_INVALID),
        (_tar(_member("CON.txt", b"x")), scan_codes.CODE_ARCHIVE_INVALID),
        (
            _tar(_member("\u00c4sset.md", b"x"), _member("a\u0308sset.md", b"y")),
            scan_codes.CODE_DUPLICATE_PATH,
        ),
        (
            _tar(_member("alias", kind=b"1", link="../outside")),
            scan_codes.CODE_ZIP_SLIP,
        ),
        (
            _tar(_member("alias", kind=b"1", link="/outside")),
            scan_codes.CODE_ZIP_SLIP,
        ),
        (
            _tar(_member("alias", kind=b"1", link="alias")),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
        (
            _tar(_member("alias", kind=b"1", link="later.txt")),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
        (
            _tar(_member("target.txt", b"x"), _member("alias", kind=b"1", link="TARGET.TXT")),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
        (
            _tar(
                _member("directory/", kind=b"5", mode=0o755),
                _member("alias", kind=b"1", link="directory"),
            ),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
        (
            _tar(_member("link", kind=b"2", link="/etc/passwd")),
            scan_codes.CODE_ZIP_SLIP,
        ),
        (
            _tar(_member("link", kind=b"2", link="SKILL.md")),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
        (
            _tar(_member("parent", b"x"), _member("parent/child", b"y")),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
    )
    state["unsafe"] = cases


@when("each unsafe archive is scanned")
def scan_unsafe(state: dict[str, Any]) -> None:
    state["unsafe_results"] = tuple(_scan(data) for data, _code in state["unsafe"])


@then("zip_slip, duplicate_path, or archive_invalid is returned at the structural boundary")
def unsafe_results(state: dict[str, Any]) -> None:
    for result, (_data, expected) in zip(state["unsafe_results"], state["unsafe"], strict=True):
        assert result.state is ScanState.FAILED
        assert tuple(finding.code for finding in result.findings) == (expected,)


@given("a TAR archive containing invalid UTF-8, hidden executables, and malicious frontmatter")
def content_archive(state: dict[str, Any]) -> None:
    members = (
        _member("SKILL.md", b"---\nname: &anchor demo\n---\n"),
        _member("broken.txt", b"\xff"),
        _member(".hidden/tool", b"plain", mode=0o755),
        _member("launcher", b"#!/bin/sh\nexit 0\n"),
    )
    state["member_orders"] = (_tar(*members), _tar(*reversed(members)))


@when("the archive is scanned in different member orders")
def scan_content_orders(state: dict[str, Any]) -> None:
    state["content_results"] = tuple(_scan(data) for data in state["member_orders"])


@then("the same ordered findings and digest are returned")
def content_results(state: dict[str, Any]) -> None:
    first, second = state["content_results"]
    assert first == second
    assert first.digest == second.digest
    assert first.state is ScanState.FAILED
    codes = tuple(finding.code for finding in first.findings)
    assert codes.count(scan_codes.CODE_INVALID_UTF8) == 1
    assert codes.count(scan_codes.CODE_HIDDEN_EXECUTABLE) == 2
    assert codes.count(scan_codes.CODE_MALICIOUS_FRONTMATTER) == 1
    assert len(codes) == 4


def test_invalid_arguments_and_no_external_io_or_tar_library() -> None:
    from ars.domains.skill import scan_tar_stream as module

    stream = _CountingStream(_tar())
    with pytest.raises(ValueError):
        module.scan_tar_stream("invalid", stream)
    assert stream.requests == []
    with pytest.raises(TypeError):
        module.scan_tar_stream(SUBJECT, object())

    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    imports = {
        alias.name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {
        node.module.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    }
    assert imports.isdisjoint({"os", "pathlib", "tarfile", "tempfile", "socket", "subprocess"})
