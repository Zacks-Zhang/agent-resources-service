"""Skill 扫描公共入口；配置、纯规则与归档读取按职责拆分。"""

from __future__ import annotations

from .scan_archive import scan_archive_bytes_with_stats
from .scan_engine import scan_entries
from .scan_models import ScanFinding, ScanVerdict
from .scan_types import ArchiveEntry, ScanLimits, ScanPolicy

__all__ = [
    "ArchiveEntry",
    "ScanLimits",
    "ScanPolicy",
    "scan_archive_bytes",
    "scan_entries",
]


def _scan_archive_bytes(
    data: bytes, policy: ScanPolicy
) -> tuple[ScanVerdict, list[ScanFinding], int]:
    return scan_archive_bytes_with_stats(data, policy)


def scan_archive_bytes(data: bytes, policy: ScanPolicy) -> tuple[ScanVerdict, list[ScanFinding]]:
    """扫描 zip 或 tar 制品字节；只读元数据与有界内容，不解包到磁盘。"""

    verdict, findings, _ = _scan_archive_bytes(data, policy)
    return verdict, findings
