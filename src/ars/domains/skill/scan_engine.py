"""受控内存文档的确定性、fail-closed Skill 扫描引擎。"""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass

from . import scan_codes
from .artifact_errors import InvalidRequest
from .artifact_scope import ensure_digest, ensure_positive
from .file_models import SkillFile, SkillFileRole
from .scan_frontmatter import normalize_frontmatter
from .scan_models import ScanFinding, ScanResult

DEFAULT_MAX_FILES = 4096
DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024

__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEFAULT_SCAN_LIMITS",
    "ScanDocument",
    "ScanLimits",
    "scan_documents",
]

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


@dataclass(frozen=True, slots=True)
class ScanLimits:
    max_files: int
    max_file_bytes: int
    max_total_bytes: int

    def __post_init__(self) -> None:
        ensure_positive(self.max_files, "max_files")
        ensure_positive(self.max_file_bytes, "max_file_bytes")
        ensure_positive(self.max_total_bytes, "max_total_bytes")


DEFAULT_SCAN_LIMITS = ScanLimits(
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
)


@dataclass(frozen=True, slots=True)
class ScanDocument:
    file: SkillFile
    content: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.file, SkillFile):
            raise TypeError("file must be a SkillFile")
        if type(self.content) is not bytes:
            raise TypeError("content must be exact bytes")
        if len(self.content) != self.file.size_bytes:
            raise ValueError("content length must match file.size_bytes")
        actual = "sha256:" + hashlib.sha256(self.content).hexdigest()
        if actual != self.file.content_digest:
            raise ValueError("content digest must match file.content_digest")


def _collect_documents(
    documents: Iterable[ScanDocument], max_files: int
) -> tuple[ScanDocument, ...] | None:
    collected: list[ScanDocument] = []
    for document in iter(documents):
        if len(collected) == max_files:
            return None
        if not isinstance(document, ScanDocument):
            raise TypeError("documents must contain ScanDocument instances")
        collected.append(document)
    return tuple(collected)


def _limit_findings(documents: tuple[ScanDocument, ...], limits: ScanLimits) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    total = 0
    total_reported = False
    for document in documents:
        size = len(document.content)
        total += size
        if size > limits.max_file_bytes:
            findings.append(ScanFinding(scan_codes.CODE_FILE_TOO_LARGE, path=document.file.path))
        if total > limits.max_total_bytes and not total_reported:
            findings.append(ScanFinding(scan_codes.CODE_TOTAL_TOO_LARGE, path=document.file.path))
            total_reported = True
    return findings


def _hidden_script(document: ScanDocument) -> bool:
    if document.file.role is not SkillFileRole.SCRIPT:
        return False
    return any(segment.startswith(".") for segment in document.file.path.split("/"))


def _frontmatter_finding(document: ScanDocument) -> ScanFinding | None:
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


def _content_findings(document: ScanDocument) -> list[ScanFinding]:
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


def _document_findings(documents: tuple[ScanDocument, ...]) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    seen: set[str] = set()
    entrypoint_present = False
    for document in documents:
        path = document.file.path
        key = unicodedata.normalize("NFC", path.casefold())
        if key in seen:
            findings.append(ScanFinding(scan_codes.CODE_DUPLICATE_PATH, path=path))
        else:
            seen.add(key)
        entrypoint_present = entrypoint_present or path == "SKILL.md"
        findings.extend(_content_findings(document))
    if not entrypoint_present:
        findings.append(ScanFinding(scan_codes.CODE_ENTRYPOINT_MISSING))
    return findings


def scan_documents(
    subject_digest: str,
    documents: Iterable[ScanDocument],
    *,
    limits: ScanLimits = DEFAULT_SCAN_LIMITS,
) -> ScanResult:
    ensure_digest(subject_digest, "subject_digest")
    if not isinstance(limits, ScanLimits):
        raise TypeError("limits must be ScanLimits")
    collected = _collect_documents(documents, limits.max_files)
    if collected is None:
        return ScanResult.failed(
            subject_digest,
            findings=(ScanFinding(scan_codes.CODE_TOO_MANY_FILES),),
        )
    limit_findings = _limit_findings(collected, limits)
    if limit_findings:
        return ScanResult.failed(subject_digest, findings=tuple(limit_findings))
    findings = tuple(_document_findings(collected))
    if findings:
        return ScanResult.failed(subject_digest, findings=findings)
    return ScanResult.passed(subject_digest)
