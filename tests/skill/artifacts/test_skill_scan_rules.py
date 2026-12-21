from __future__ import annotations

import hashlib
from typing import Any

import pytest
from pytest_bdd import given, scenario, then, when

from ars.domains.skill import scan_codes, scan_engine, scan_rules
from ars.domains.skill.file_models import SkillFile, SkillFileRole
from ars.domains.skill.scan_engine import ScanDocument
from ars.domains.skill.scan_models import ScanFinding

FEATURE = "../../../features/skill/scan_batch_rules.feature"
SUBJECT = "sha256:" + "a" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
EXPECTED_HIDDEN_EXECUTABLES = 2


@pytest.fixture
def scenario_state() -> dict[str, Any]:
    return {}


def _doc(
    path: str,
    content: bytes = VALID_SKILL,
    role: SkillFileRole = SkillFileRole.REFERENCE,
) -> ScanDocument:
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    return ScanDocument(SkillFile(path, digest, len(content), role), content)


def _codes(findings: tuple[ScanFinding, ...]) -> tuple[str, ...]:
    return tuple(finding.code for finding in findings)


@scenario(FEATURE, "Pure document rules combine findings independently of input order")
def test_pure_rules_are_order_independent() -> None:
    pass


@given("controlled documents with combined rule failures")
def combined_documents(scenario_state: dict[str, Any]) -> None:
    scenario_state["documents"] = [
        _doc("SKILL.md"),
        _doc("\u00c4sset.md", b"one"),
        _doc("\u00e4SSET.md", b"two"),
        _doc(".cache/tool", b"plain", SkillFileRole.SCRIPT),
        _doc("bin/tool", b"#!/bin/sh\n"),
        _doc("broken.txt", b"\xff"),
        _doc(".hidden/readme.txt", b"not a script"),
    ]


@when("the document rules and scan engine evaluate the documents in different orders")
def evaluate_combined(scenario_state: dict[str, Any]) -> None:
    documents = scenario_state["documents"]
    scenario_state["before"] = tuple((id(doc), doc) for doc in documents)
    scenario_state["first"] = scan_rules.evaluate_document_rules(documents)
    scenario_state["second"] = scan_rules.evaluate_document_rules(reversed(documents))
    scenario_state["engine"] = scan_engine.scan_documents(SUBJECT, documents)


@then("the ordered findings and engine result are identical without mutating inputs")
def assert_combined(scenario_state: dict[str, Any]) -> None:
    first = scenario_state["first"]
    second = scenario_state["second"]
    engine_result = scenario_state["engine"]
    assert first == second == engine_result.findings
    assert [(item.code, item.path) for item in first] == [
        (scan_codes.CODE_HIDDEN_EXECUTABLE, ".cache/tool"),
        (scan_codes.CODE_HIDDEN_EXECUTABLE, "bin/tool"),
        (scan_codes.CODE_INVALID_UTF8, "broken.txt"),
        (scan_codes.CODE_DUPLICATE_PATH, "\u00c4sset.md"),
    ]
    assert set(_codes(first)) == {
        scan_codes.CODE_DUPLICATE_PATH,
        scan_codes.CODE_HIDDEN_EXECUTABLE,
        scan_codes.CODE_INVALID_UTF8,
    }
    assert _codes(first).count(scan_codes.CODE_HIDDEN_EXECUTABLE) == EXPECTED_HIDDEN_EXECUTABLES
    duplicate = next(item for item in first if item.code == scan_codes.CODE_DUPLICATE_PATH)
    assert duplicate.path == "\u00c4sset.md"
    assert tuple((id(doc), doc) for doc in scenario_state["documents"]) == scenario_state["before"]


def test_rule_boundaries() -> None:
    cases = {
        scan_codes.CODE_INVALID_UTF8: (_doc("SKILL.md", b"\xff"),),
        scan_codes.CODE_FRONTMATTER_MISSING: (_doc("SKILL.md", b"# no frontmatter\n"),),
        scan_codes.CODE_MALICIOUS_FRONTMATTER: (_doc("SKILL.md", b"---\nname: true\n---\n"),),
        scan_codes.CODE_ENTRYPOINT_MISSING: (_doc(".hidden/readme.txt", b"plain"),),
    }
    for expected, documents in cases.items():
        findings = scan_rules.evaluate_document_rules(documents)
        assert _codes(findings) == (expected,)
        assert scan_engine.scan_documents(SUBJECT, documents).findings == findings
