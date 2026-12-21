from __future__ import annotations

import ast
import hashlib
from collections.abc import Callable, Iterator
from dataclasses import FrozenInstanceError
from itertools import count
from pathlib import Path
from typing import Any, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import scan_codes
from ars.domains.skill import scan_engine as engine
from ars.domains.skill.file_models import SkillFile, SkillFileRole
from ars.domains.skill.scan_frontmatter import MAX_FRONTMATTER_FIELDS, MAX_FRONTMATTER_VALUE_CHARS
from ars.domains.skill.scan_models import ScanFinding, ScanResult
from ars.domains.skill.scan_types import FindingSeverity, ScanState

scenarios("../../../features/skill/scan_engine.feature")

SUBJECT = "sha256:" + "b" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
EXPECTED_INVALID_UTF8 = 10
EXPECTED_HIDDEN_EXECUTABLE = 12
EXPECTED_REJECTIONS = 17


def _doc(
    path: str,
    content: bytes = VALID_SKILL,
    role: SkillFileRole = SkillFileRole.REFERENCE,
) -> engine.ScanDocument:
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    return engine.ScanDocument(SkillFile(path, digest, len(content), role), content)


def _codes(result: ScanResult) -> tuple[str, ...]:
    return tuple(finding.code for finding in result.findings)


@pytest.fixture
def scenario_state() -> dict[str, Any]:
    return {}


@given("a valid in-memory Skill document set")
def valid_documents(scenario_state: dict[str, Any]) -> None:
    scenario_state["documents"] = [
        _doc("SKILL.md"),
        _doc("references/guide.md", b"guide\n"),
    ]


@when("the document set is scanned repeatedly")
def scan_repeatedly(scenario_state: dict[str, Any]) -> None:
    documents = scenario_state["documents"]
    before = list(documents)
    scenario_state["first"] = engine.scan_documents(SUBJECT, documents)
    scenario_state["second"] = engine.scan_documents(SUBJECT, documents)
    scenario_state["unchanged"] = before == documents


@then("the scan passes without findings or input mutation")
def valid_result(scenario_state: dict[str, Any]) -> None:
    first, second = scenario_state["first"], scenario_state["second"]
    assert first == second
    assert first.digest == second.digest
    assert first.state is ScanState.PASSED and first.findings == () and first.error is None
    assert scenario_state["unchanged"]
    warning = ScanFinding(
        scan_codes.CODE_HIDDEN_EXECUTABLE,
        FindingSeverity.WARNING,
        path="warning.txt",
    )
    assert ScanResult.passed(SUBJECT, findings=(warning,)).state is ScanState.PASSED


@given("document sets beyond each resource budget")
def over_budget_documents(scenario_state: dict[str, Any]) -> None:
    consumed: list[int] = []
    total_consumed: list[int] = []

    def stream() -> Iterator[engine.ScanDocument]:
        for index in count():
            consumed.append(index)
            yield _doc(f"file-{index}.txt", b"x")

    def total_stream() -> Iterator[engine.ScanDocument]:
        for index, size in enumerate((4, 4, 1, 1)):
            total_consumed.append(index)
            yield _doc(f"total-{index}.txt", b"x" * size)

    scenario_state["stream"] = stream
    scenario_state["consumed"] = consumed
    scenario_state["total_stream"] = total_stream
    scenario_state["total_consumed"] = total_consumed


@when("each document set is scanned")
def scan_resources(scenario_state: dict[str, Any]) -> None:
    scenario_state["file_result"] = engine.scan_documents(
        SUBJECT,
        (_doc("large.txt", b"12345"),),
        limits=engine.ScanLimits(10, 4, 4),
    )
    scenario_state["total_result"] = engine.scan_documents(
        SUBJECT,
        scenario_state["total_stream"](),
        limits=engine.ScanLimits(10, 4, 8),
    )
    scenario_state["count_result"] = engine.scan_documents(
        SUBJECT,
        scenario_state["stream"](),
        limits=engine.ScanLimits(2, 4, 2),
    )


@then("the matching resource code is returned at the exact violating element")
def resource_results(scenario_state: dict[str, Any]) -> None:
    file_result = scenario_state["file_result"]
    total_result = scenario_state["total_result"]
    count_result = scenario_state["count_result"]
    assert file_result.state is ScanState.FAILED
    assert _codes(file_result) == (scan_codes.CODE_FILE_TOO_LARGE,)
    assert total_result.state is ScanState.FAILED
    assert _codes(total_result) == (scan_codes.CODE_TOTAL_TOO_LARGE,)
    assert scenario_state["total_consumed"] == [0, 1, 2]
    assert _codes(count_result) == (scan_codes.CODE_TOO_MANY_FILES,)
    assert scenario_state["consumed"] == [0, 1, 2]
    boundary_documents = (_doc("SKILL.md"), _doc("empty.txt", b""))
    boundary = engine.scan_documents(
        SUBJECT,
        boundary_documents,
        limits=engine.ScanLimits(2, len(VALID_SKILL), len(VALID_SKILL)),
    )
    assert boundary.state is ScanState.PASSED


@given("equivalent duplicate paths and a document set without SKILL.md")
def duplicate_and_missing_documents(scenario_state: dict[str, Any]) -> None:
    scenario_state["duplicates"] = (
        _doc("SKILL.md"),
        _doc("\u00c4sset.md", b"a"),
        _doc("\u00e4sset.md", b"b"),
    )
    scenario_state["missing"] = (_doc("skill.md"), _doc("references/readme.md"))


@when("the structural document sets are scanned")
def scan_structure(scenario_state: dict[str, Any]) -> None:
    scenario_state["duplicates_result"] = engine.scan_documents(
        SUBJECT, scenario_state["duplicates"]
    )
    scenario_state["missing_results"] = (
        engine.scan_documents(SUBJECT, scenario_state["missing"]),
        engine.scan_documents(SUBJECT, ()),
    )


@then("duplicate_path and entrypoint_missing are returned")
def structure_results(scenario_state: dict[str, Any]) -> None:
    duplicates = scenario_state["duplicates_result"]
    assert duplicates.state is ScanState.FAILED
    assert _codes(duplicates) == (scan_codes.CODE_DUPLICATE_PATH,)
    assert duplicates.findings[0].path == "\u00c4sset.md"
    for result in scenario_state["missing_results"]:
        assert result.state is ScanState.FAILED
        assert _codes(result) == (scan_codes.CODE_ENTRYPOINT_MISSING,)


@given("documents with invalid UTF-8 and executable signatures")
def executable_documents(scenario_state: dict[str, Any]) -> None:
    mach_o = (
        b"\xfe\xed\xfa\xce...",
        b"\xce\xfa\xed\xfe...",
        b"\xfe\xed\xfa\xcf...",
        b"\xcf\xfa\xed\xfe...",
        b"\xca\xfe\xba\xbe...",
        b"\xbe\xba\xfe\xca...",
        b"\xca\xfe\xba\xbf...",
        b"\xbf\xba\xfe\xca...",
    )
    documents = [_doc("SKILL.md")]
    documents.extend(
        (
            _doc("plain.sh", b"echo plain", SkillFileRole.SCRIPT),
            _doc(".hidden/readme.txt", b"readable"),
            _doc(".hidden/tool", b"plain", SkillFileRole.SCRIPT),
            _doc("shebang", b"#!/bin/sh\nexit 0\n"),
            _doc("elf", b"\x7fELF\x00"),
            _doc("pe.exe", b"MZ\x90\x00"),
            _doc("broken.txt", b"\xff"),
        )
    )
    documents.extend(_doc(f"mach-o-{index}", magic) for index, magic in enumerate(mach_o))
    scenario_state["executable_documents"] = documents


@when("the documents are scanned")
def scan_executables(scenario_state: dict[str, Any]) -> None:
    documents = scenario_state["executable_documents"]
    scenario_state["executable_result"] = engine.scan_documents(SUBJECT, documents)
    scenario_state["reversed_result"] = engine.scan_documents(SUBJECT, reversed(documents))


@then("invalid_utf8 and hidden_executable findings are returned")
def executable_results(scenario_state: dict[str, Any]) -> None:
    result = scenario_state["executable_result"]
    assert result == scenario_state["reversed_result"]
    assert result.digest == scenario_state["reversed_result"].digest
    assert result.state is ScanState.FAILED
    assert _codes(result).count(scan_codes.CODE_INVALID_UTF8) == EXPECTED_INVALID_UTF8
    assert _codes(result).count(scan_codes.CODE_HIDDEN_EXECUTABLE) == EXPECTED_HIDDEN_EXECUTABLE
    assert all(finding.severity is FindingSeverity.ERROR for finding in result.findings)


@given("SKILL.md documents with missing and rejected frontmatter")
def frontmatter_documents(scenario_state: dict[str, Any]) -> None:
    too_many = "".join(f"key-{index}: value\n" for index in range(MAX_FRONTMATTER_FIELDS + 1))
    scenario_state["missing_frontmatter"] = _doc("SKILL.md", b"# no frontmatter\n")
    scenario_state["malicious_frontmatter"] = tuple(
        _doc("SKILL.md", content)
        for content in (
            b"---\nname: &anchor demo\n---\n",
            b"---\nname: true\n---\n",
            b"---\nvalue: " + b"x" * (MAX_FRONTMATTER_VALUE_CHARS + 1) + b"\n---\n",
            f"---\n{too_many}---\n".encode(),
            b"--- trailing\nname: demo\n---\n",
        )
    )


@when("each entrypoint is scanned")
def scan_frontmatter(scenario_state: dict[str, Any]) -> None:
    scenario_state["frontmatter_results"] = (
        engine.scan_documents(SUBJECT, (scenario_state["missing_frontmatter"],)),
        *(
            engine.scan_documents(SUBJECT, (document,))
            for document in scenario_state["malicious_frontmatter"]
        ),
    )


@then("missing and malicious frontmatter findings are distinguished")
def frontmatter_results(scenario_state: dict[str, Any]) -> None:
    missing, *malicious = scenario_state["frontmatter_results"]
    assert missing.state is ScanState.FAILED
    assert _codes(missing) == (scan_codes.CODE_FRONTMATTER_MISSING,)
    for result in malicious:
        assert result.state is ScanState.FAILED
        assert _codes(result) == (scan_codes.CODE_MALICIOUS_FRONTMATTER,)


@given("malformed limits, documents, and caller arguments")
def malformed_arguments(scenario_state: dict[str, Any]) -> None:
    scenario_state["checks"] = []


@when("the invalid scans are attempted")
def attempt_invalid_scans(scenario_state: dict[str, Any]) -> None:
    checks = scenario_state["checks"]

    def rejects(expected: type[Exception], call: Callable[[], object]) -> None:
        with pytest.raises(expected):
            call()
        checks.append(True)

    invalid_limits = (
        ("1", 1, 1),
        (True, 1, 1),
        (1, 0, 1),
        (1, False, 1),
        (1, 1, -1),
        (1, 1, True),
    )
    for values in invalid_limits:
        rejects(ValueError, lambda values=values: engine.ScanLimits(*cast(Any, values)))
    limits = engine.ScanLimits(1, 1, 1)
    rejects(FrozenInstanceError, lambda: setattr(limits, "max_files", 2))

    content = b"x"
    valid = _doc("x.txt", content)
    rejects(TypeError, lambda: engine.ScanDocument(cast(Any, object()), content))
    rejects(FrozenInstanceError, lambda: setattr(valid, "content", b"y"))
    rejects(TypeError, lambda: engine.ScanDocument(valid.file, cast(Any, bytearray(content))))
    wrong_length = SkillFile("x.txt", valid.file.content_digest, 2)
    rejects(ValueError, lambda: engine.ScanDocument(wrong_length, content))
    wrong_digest = SkillFile("x.txt", "sha256:" + "0" * 64, 1)
    rejects(ValueError, lambda: engine.ScanDocument(wrong_digest, content))

    rejects(ValueError, lambda: engine.scan_documents("bad", (valid,)))
    rejects(TypeError, lambda: engine.scan_documents(SUBJECT, (valid,), limits=cast(Any, None)))
    rejects(TypeError, lambda: engine.scan_documents(SUBJECT, cast(Any, None)))
    rejects(TypeError, lambda: engine.scan_documents(SUBJECT, (cast(Any, object()),)))

    def broken() -> Iterator[engine.ScanDocument]:
        yield valid
        raise RuntimeError("broken iterator")

    rejects(RuntimeError, lambda: engine.scan_documents(SUBJECT, broken()))


@then("each call raises a type or value error instead of passing")
def invalid_scan_results(scenario_state: dict[str, Any]) -> None:
    checks = scenario_state["checks"]
    assert len(checks) == EXPECTED_REJECTIONS and all(checks)


def test_duplicate_group_representative_and_digest_are_order_independent() -> None:
    documents = [
        _doc("SKILL.md"),
        _doc("\u00c4sset.md", b"\xff"),
        _doc("\u00e4SSET.md", b"second"),
        _doc("bad", b"\xff"),
    ]
    orders = (
        documents,
        list(reversed(documents)),
        [documents[2], documents[3], documents[0], documents[1]],
    )
    # SkillFile paths are already NFC; use the lexicographic minimum input path per group.
    expected_findings = {
        ScanFinding(scan_codes.CODE_DUPLICATE_PATH, path="\u00c4sset.md"),
        ScanFinding(scan_codes.CODE_INVALID_UTF8, path="\u00c4sset.md"),
        ScanFinding(scan_codes.CODE_INVALID_UTF8, path="bad"),
    }
    results: list[ScanResult] = []
    for ordered in orders:
        before = list(ordered)
        result = engine.scan_documents(SUBJECT, ordered)
        results.append(result)
        assert ordered == before
        assert all(after is prior for after, prior in zip(ordered, before, strict=True))
    assert all(result.state is ScanState.FAILED for result in results)
    outcomes = [(result.findings, result.digest) for result in results]
    assert outcomes == [outcomes[0]] * len(outcomes)
    assert set(results[0].findings) == expected_findings
    duplicates = [
        finding for finding in results[0].findings if finding.code == scan_codes.CODE_DUPLICATE_PATH
    ]
    assert len(duplicates) == 1 and duplicates[0].path == "\u00c4sset.md"
    assert len({result.digest for result in results}) == 1


def test_module_source_has_no_external_io_dynamic_execution_or_archive_parsing() -> None:
    source = Path(engine.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imports = {
        node.module.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    } | {
        alias.name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert imports.isdisjoint(
        {"os", "pathlib", "socket", "subprocess", "urllib", "http", "zipfile", "tarfile"}
    )
    assert calls.isdisjoint({"open", "eval", "exec", "compile", "__import__"})
    assert isinstance(engine.DEFAULT_SCAN_LIMITS, engine.ScanLimits)
    assert (
        engine.DEFAULT_SCAN_LIMITS.max_files,
        engine.DEFAULT_SCAN_LIMITS.max_file_bytes,
        engine.DEFAULT_SCAN_LIMITS.max_total_bytes,
    ) == (4096, 4 * 1024 * 1024, 32 * 1024 * 1024)
    assert engine.__all__ == [
        "DEFAULT_MAX_FILE_BYTES",
        "DEFAULT_MAX_FILES",
        "DEFAULT_MAX_TOTAL_BYTES",
        "DEFAULT_SCAN_LIMITS",
        "ScanDocument",
        "ScanLimits",
        "scan_documents",
    ]
