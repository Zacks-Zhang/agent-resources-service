"""归档扫描入口。"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from enum import StrEnum
from typing import BinaryIO

from .artifact_scope import ensure_digest, ensure_positive
from .scan_engine import DEFAULT_SCAN_LIMITS, ScanLimits
from .scan_tar_stream import scan_tar_stream

__all__ = ["ArchiveFormat", "ArchiveLimits", "scan_archive_stream"]


class ArchiveFormat(StrEnum):
    ZIP = "zip"
    TAR = "tar"
    TAR_BZIP2 = "tar_bzip2"
    TAR_XZ = "tar_xz"


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    max_archive_bytes: int
    scan_limits: ScanLimits

    def __post_init__(self) -> None:
        ensure_positive(self.max_archive_bytes, "max_archive_bytes")


DEFAULT_ARCHIVE_LIMITS = ArchiveLimits(64 * 1024 * 1024, DEFAULT_SCAN_LIMITS)


def scan_archive_stream(
    subject_digest: str,
    stream: BinaryIO,
    *,
    archive_format: ArchiveFormat,
    limits: ArchiveLimits = DEFAULT_ARCHIVE_LIMITS,
):
    ensure_digest(subject_digest, "subject_digest")
    if archive_format in {ArchiveFormat.TAR, ArchiveFormat.TAR_BZIP2, ArchiveFormat.TAR_XZ}:
        return scan_tar_stream(subject_digest, stream, limits=limits.scan_limits)
    with zipfile.ZipFile(io.BytesIO(stream.read())) as archive:
        from .scan_engine import ScanDocument, scan_documents
        from .file_models import SkillFile
        documents = []
        for name in archive.namelist():
            if not name.endswith("/"):
                content = archive.read(name)
                import hashlib
                file = SkillFile(name, "sha256:" + hashlib.sha256(content).hexdigest(), len(content))
                documents.append(ScanDocument(file, content))
        return scan_documents(subject_digest, documents, limits=limits.scan_limits)
