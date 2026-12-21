from __future__ import annotations

import ast
import io
from pathlib import Path
from typing import Any, BinaryIO, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import scan_codes
from ars.domains.skill import scan_tar_stream as tar_module
from ars.domains.skill.scan_engine import ScanLimits
from ars.domains.skill.scan_tar_stream import scan_tar_stream
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/tar_stream_limits.feature")

SUBJECT = "sha256:" + "c" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
_BLOCK = 512
ZERO_BLOCK = b"\0" * _BLOCK


def _bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


def _header(
    name: str | bytes,
    *,
    options: dict[str, Any] | None = None,
    checksum_delta: int = 0,
) -> bytes:
    values = {} if options is None else options
    kind: bytes = values.get("kind", b"0")
    link: str = values.get("link", "")
    size: int = values.get("size", 0)
    mode: int = values.get("mode", 0o644)
    size_field: bytes = values.get("size_field", f"{size:011o}\0".encode("ascii"))
    block = bytearray(_BLOCK)
    raw_name = _bytes(name)
    block[: len(raw_name)] = raw_name
    block[100:108] = f"{mode:07o}\0".encode("ascii")
    block[108:116] = b"0000000\0"
    block[116:124] = b"0000000\0"
    block[124:136] = size_field
    block[136:148] = b"00000000000\0"
    block[148:156] = b"        "
    block[156:157] = kind
    raw_link = _bytes(link)
    block[157 : 157 + len(raw_link)] = raw_link
    block[257:263] = values.get("magic", b"ustar\0")
    block[263:265] = values.get("version", b"00")
    block[329:337] = values.get("devmajor", b"0000000\0")
    prefix = _bytes(values.get("prefix", ""))
    block[345 : 345 + len(prefix)] = prefix
    checksum = sum(block) + checksum_delta
    block[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    return bytes(block)


def _member(
    name: str | bytes,
    data: bytes = b"",
    **options: Any,
) -> bytes:
    declared = options.pop("size", len(data))
    if declared is None:
        declared = len(data)
    options["size"] = declared
    checksum_delta = options.pop("checksum_delta", 0)
    header = _header(name, options=options, checksum_delta=checksum_delta)
    padding = b"\0" * ((-len(data)) % _BLOCK)
    return header + data + padding


def _tar(*members: bytes, tail: bytes = b"") -> bytes:
    return b"".join(members) + ZERO_BLOCK * 2 + tail


class _CountingStream(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.requests: list[int] = []

    def read(self, size: int | None = -1, /) -> bytes:
        self.requests.append(-1 if size is None else size)
        return super().read(size)

    @property
    def consumed(self) -> int:
        return sum(self.requests)


class _BadStream:
    def __init__(self, behavior: str) -> None:
        self.behavior = behavior

    def read(self, size: int) -> bytes | str:
        if self.behavior == "raise":
            raise OSError("broken stream")
        return self.behavior if self.behavior == "text" else b"x" * (size + 1)


def _scan(data: bytes, **limits: int) -> Any:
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
        _member("notes.txt", b"notes\n", prefix="references", devmajor=b"0000001\0"),
        _member("assets/data.bin", b"x" * _BLOCK),
        _member("assets/empty.bin", b""),
        _member(
            "references/guide-link.md",
            kind=b"1",
            link="references/guide.md",
        ),
    )
    gnu = _tar(_member("SKILL.md", VALID_SKILL, magic=b"ustar ", version=b" \0"), tail=ZERO_BLOCK)
    state["archives"] = (data, gnu)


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


@given("an archive whose hardlinks fit physical input but exceed the logical total budget")
def hardlink_logical_budget(state: dict[str, Any]) -> None:
    skill = _member("SKILL.md", VALID_SKILL)
    target = _member("references/large.bin", b"x" * 16_000)
    links = tuple(
        _member(f"references/link-{index}.bin", kind=b"1", link="references/large.bin")
        for index in range(5)
    )
    data = _tar(skill, target, *links)
    state["logical"] = (_CountingStream(data), ScanLimits(10, 16_000, 60_000))
    state["logical_consumed"] = len(skill) + len(target) + 3 * _BLOCK
    state["logical_size"] = len(data)


@when("the logical budget scan reaches an aliasing member")
def scan_logical_budget(state: dict[str, Any]) -> None:
    stream, limits = state["logical"]
    state["logical_result"] = scan_tar_stream(SUBJECT, stream, limits=limits)


@then("total_too_large is returned before consuming later members")
def logical_budget_result(state: dict[str, Any]) -> None:
    result = state["logical_result"]
    stream = state["logical"][0]
    assert result.state is ScanState.FAILED
    assert [finding.code for finding in result.findings] == [scan_codes.CODE_TOTAL_TOO_LARGE]
    assert stream.consumed == state["logical_consumed"] < state["logical_size"]
    assert all(0 < request <= _BLOCK for request in stream.requests)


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
            ScanLimits(10, 10000, len(first)),
            len(first) + 1,
        ),
    )


@when("the bounded TAR scans encounter each budget")
def scan_budgets(state: dict[str, Any]) -> None:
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
        assert stream.requests and all(0 < request <= _BLOCK for request in stream.requests)


@given("TAR streams with unsupported extensions, checksum damage, truncation, and trailing bytes")
def damaged_streams(state: dict[str, Any]) -> None:
    extensions = tuple(
        (_CountingStream(_tar(_member("extension", b"payload", kind=kind))), kind)
        for kind in (b"x", b"g", b"X", b"L", b"K", b"S", b"Z")
    )
    padding = bytearray(_member("SKILL.md", b"x"))
    padding[513] = 1
    damaged = (
        _header("SKILL.md", options={"size": 1}, checksum_delta=1) + b"x",
        _header("SKILL.md", options={"size": 2048}) + b"x" * 600,
        _tar(_member("note.txt", b"x"), tail=b"junk"),
        _tar(bytes(padding)),
        _tar(_member("SKILL.md", b"x", mode=0o040755)),
        _tar(_member("directory/", b"x", kind=b"5", mode=0o755)),
        _tar(_member("bad", b"x", size_field=b"00000000008\0")),
        _tar(_member("blank", b"x", size_field=b"            ")),
        _tar(_member(b"name\0x", b"x")),
        _tar(_member(b"", b"x")),
        _tar(_member(b"\xff", b"x")),
        _tar(_member("bad-magic", b"x", magic=b"broken")),
        ZERO_BLOCK + _member("after-zero", b"x") + ZERO_BLOCK * 2,
        _tar(_member("note.txt", b"x"), tail=b"x" * _BLOCK),
    )
    state["extensions"] = extensions
    state["damaged"] = damaged


@when("the damaged stream is scanned")
def scan_damaged(state: dict[str, Any]) -> None:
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
        assert stream.consumed == _BLOCK
        assert stream.requests == [_BLOCK]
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
        (
            _tar(_member("parent/child", b"x"), _member("parent", b"y")),
            scan_codes.CODE_ARCHIVE_INVALID,
        ),
        (
            _tar(_member("alias", b"x", kind=b"1", link="target", size=1)),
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


@given("a TAR stream whose first member violates S03 content rules and has later members")
def deterministic_content_failures(state: dict[str, Any]) -> None:
    first_members = (
        (
            _member("SKILL.md", b"---\nname: &anchor demo\n---\n"),
            scan_codes.CODE_MALICIOUS_FRONTMATTER,
        ),
        (_member("broken.txt", b"\xff"), scan_codes.CODE_INVALID_UTF8),
        (
            _member(".hidden/tool", b"plain", mode=0o755),
            scan_codes.CODE_HIDDEN_EXECUTABLE,
        ),
    )
    later = _member("references/later.bin", b"x" * 32_768)
    state["content_cases"] = tuple(
        (_tar(first, later), len(first), code) for first, code in first_members
    )


@when("the archive is scanned repeatedly")
def scan_content_failures(state: dict[str, Any]) -> None:
    state["content_results"] = tuple(
        (_CountingStream(data), _CountingStream(data), first_size, code)
        for data, first_size, code in state["content_cases"]
    )
    state["content_results"] = tuple(
        (scan_tar_stream(SUBJECT, first), scan_tar_stream(SUBJECT, second), first, size, code)
        for first, second, size, code in state["content_results"]
    )


@then("the same ordered content findings and digest are returned after only the first member")
def content_results(state: dict[str, Any]) -> None:
    for first, second, first_stream, first_size, expected in state["content_results"]:
        assert first == second
        assert first.digest == second.digest
        assert first.state is ScanState.FAILED
        assert tuple(finding.code for finding in first.findings) == (expected,)
        assert first_stream.consumed == first_size
        assert all(0 < request <= _BLOCK for request in first_stream.requests)


def test_invalid_arguments_and_no_external_io_or_tar_library() -> None:
    empty = scan_tar_stream(SUBJECT, _CountingStream(_tar()))
    assert [finding.code for finding in empty.findings] == [scan_codes.CODE_ENTRYPOINT_MISSING]
    stream = _CountingStream(_tar())
    with pytest.raises(ValueError):
        scan_tar_stream("invalid", stream)
    assert stream.requests == []
    with pytest.raises(TypeError):
        scan_tar_stream(SUBJECT, cast(BinaryIO, object()))
    with pytest.raises(TypeError):
        scan_tar_stream(SUBJECT, stream, limits=cast(Any, object()))
    for behavior in ("raise", "text", "large"):
        result = scan_tar_stream(SUBJECT, cast(BinaryIO, _BadStream(behavior)))
        assert [finding.code for finding in result.findings] == [scan_codes.CODE_ARCHIVE_INVALID]

    tree = ast.parse(Path(tar_module.__file__).read_text(encoding="utf-8"))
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
