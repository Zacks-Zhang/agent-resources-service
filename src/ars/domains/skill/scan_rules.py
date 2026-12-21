"""纯内容、路径与 frontmatter 的确定性 Skill 扫描规则。"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from typing import Protocol

from . import scan_codes
from .artifact_errors import InvalidRequest
from .file_models import SkillFile, SkillFileRole
from .scan_frontmatter import normalize_frontmatter
from .scan_models import ScanFinding

_EXECUTABLE_MAGICS = (
    b"#!",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
    b"MZ",
)


class RuleDocument(Protocol):
    """已通过边界校验、可交给纯规则读取的文档视图。"""

    @property
    def file(self) -> SkillFile: ...

    @property
    def content(self) -> bytes: ...


def _hidden_script(document: RuleDocument) -> bool:
    if document.file.role is not SkillFileRole.SCRIPT:
        return False
    return any(segment.startswith(".") for segment in document.file.path.split("/"))


def _frontmatter_finding(document: RuleDocument) -> ScanFinding | None:
    try:
        normalize_frontmatter(document.content)
    except InvalidRequest as error:
        code = (
            scan_codes.CODE_FRONTMATTER_MISSING
            if error.details.get("reason") == "frontmatter_missing"
            else scan_codes.CODE_MALICIOUS_FRONTMATTER
        )
        return ScanFinding(code, path=document.file.path)
    return None


def _content_findings(document: RuleDocument) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    if _hidden_script(document) or document.content.startswith(_EXECUTABLE_MAGICS):
        findings.append(ScanFinding(scan_codes.CODE_HIDDEN_EXECUTABLE, path=document.file.path))
    try:
        document.content.decode("utf-8")
    except UnicodeDecodeError:
        findings.append(ScanFinding(scan_codes.CODE_INVALID_UTF8, path=document.file.path))
        return findings
    if document.file.path == "SKILL.md":
        frontmatter = _frontmatter_finding(document)
        if frontmatter is not None:
            findings.append(frontmatter)
    return findings


def _duplicate_findings(documents: tuple[RuleDocument, ...]) -> list[ScanFinding]:
    groups: dict[str, list[str]] = {}
    for document in documents:
        path = document.file.path
        key = unicodedata.normalize("NFC", path.casefold())
        groups.setdefault(key, []).append(path)
    return [
        ScanFinding(scan_codes.CODE_DUPLICATE_PATH, path=min(paths))
        for paths in groups.values()
        if len(paths) > 1
    ]


def evaluate_document_rules(documents: Iterable[RuleDocument]) -> tuple[ScanFinding, ...]:
    """对受控文档视图评估纯规则，返回与输入迭代顺序无关的稳定排序。"""

    collected = tuple(documents)
    findings = _duplicate_findings(collected)
    entrypoint_present = False
    for document in collected:
        path = document.file.path
        entrypoint_present = entrypoint_present or path == "SKILL.md"
        findings.extend(_content_findings(document))
    if not entrypoint_present:
        findings.append(ScanFinding(scan_codes.CODE_ENTRYPOINT_MISSING))
    return tuple(sorted(findings, key=lambda finding: finding._sort_key))
