"""Skill 发布证据记录、目标与 verifier/reader 端口。

D01 不实现 D02 的依赖/签名事实表。``EvidenceRecordReader`` 由 D02 实现；
``release_proof.VerificationAuthority`` 从真实记录签发内部 proof。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Protocol

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    require_instance,
)
from .scan_models import ScanVerdict

if TYPE_CHECKING:
    from .release_proof import VerificationProof, VerifiedEvidence

__all__ = [
    "EvidenceKind",
    "EvidenceRecord",
    "EvidenceRecordReader",
    "EvidenceReference",
    "EvidenceVerificationError",
    "EvidenceVerificationTarget",
    "EvidenceVerifier",
    "PublishEvidence",
    "VerificationRequest",
]


class EvidenceKind(StrEnum):
    """服务端验证记录的类型。"""

    DEPENDENCY_CLOSURE = "dependency_closure"
    SKILL_SCAN = "skill_scan"
    SIGNATURE_PROVENANCE = "signature_provenance"


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    """指向服务端不可变验证记录的引用与摘要。"""

    kind: EvidenceKind
    reference_id: str
    digest: str

    def __post_init__(self) -> None:
        require_instance(self.kind, EvidenceKind, "kind")
        ensure_nonempty(self.reference_id, "reference_id")
        ensure_digest(self.digest, "digest")

    def to_mapping(self) -> dict[str, str]:
        return {
            "kind": self.kind.value,
            "reference_id": self.reference_id,
            "digest": self.digest,
        }


@dataclass(frozen=True, slots=True)
class PublishEvidence:
    """进入 verified 所需的三类服务端记录引用；缺失项不能视为通过。"""

    dependency_closure: EvidenceReference | None = None
    scan_report: EvidenceReference | None = None
    signature_provenance: EvidenceReference | None = None

    def __post_init__(self) -> None:
        expected = (
            ("dependency_closure", self.dependency_closure, EvidenceKind.DEPENDENCY_CLOSURE),
            ("scan_report", self.scan_report, EvidenceKind.SKILL_SCAN),
            (
                "signature_provenance",
                self.signature_provenance,
                EvidenceKind.SIGNATURE_PROVENANCE,
            ),
        )
        for name, reference, kind in expected:
            if reference is None:
                continue
            require_instance(reference, EvidenceReference, name)
            if reference.kind is not kind:
                raise ValueError(f"{name} evidence kind must be {kind.value}")

    @property
    def complete(self) -> bool:
        return all(
            reference is not None
            for reference in (
                self.dependency_closure,
                self.scan_report,
                self.signature_provenance,
            )
        )

    def missing(self) -> tuple[str, ...]:
        missing: list[str] = []
        if self.dependency_closure is None:
            missing.append("dependency_closure")
        if self.scan_report is None:
            missing.append("scan_report")
        if self.signature_provenance is None:
            missing.append("signature_provenance")
        return tuple(missing)

    def to_mapping(self) -> dict[str, object]:
        return {
            "dependency_closure": (
                self.dependency_closure.to_mapping()
                if self.dependency_closure is not None
                else None
            ),
            "scan_report": self.scan_report.to_mapping() if self.scan_report is not None else None,
            "signature_provenance": (
                self.signature_provenance.to_mapping()
                if self.signature_provenance is not None
                else None
            ),
        }


class EvidenceVerificationError(ValueError):
    """真实记录不匹配、缺失或 proof 不可验证。"""


@dataclass(frozen=True, slots=True)
class EvidenceVerificationTarget:
    """verifier 必须绑定的 caller、version、内容摘要与固定依赖锁。"""

    scope: CallerScope
    skill_id: str
    version_id: str
    content_digest: str
    lock_reference: str

    def __post_init__(self) -> None:
        require_instance(self.scope, CallerScope, "scope")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_digest(self.content_digest, "content_digest")
        ensure_nonempty(self.lock_reference, "lock_reference")


@dataclass(frozen=True, slots=True)
class VerificationRequest:
    """应用层向服务端 verifier 提交的核验请求。"""

    target: EvidenceVerificationTarget
    references: PublishEvidence
    issued_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.target, EvidenceVerificationTarget, "target")
        require_instance(self.references, PublishEvidence, "references")
        ensure_aware(self.issued_at, "issued_at")


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    """D02 reader 从真实不可变记录构造的服务端核验记录。"""

    kind: EvidenceKind
    scope: CallerScope
    skill_id: str
    version_id: str
    content_digest: str
    reference_id: str
    digest: str
    recorded_at: datetime
    lock_reference: str | None = None
    verdict: ScanVerdict | None = None
    verified: bool = True

    def __post_init__(self) -> None:
        require_instance(self.kind, EvidenceKind, "kind")
        require_instance(self.scope, CallerScope, "scope")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_digest(self.content_digest, "content_digest")
        ensure_nonempty(self.reference_id, "reference_id")
        ensure_digest(self.digest, "digest")
        ensure_aware(self.recorded_at, "recorded_at")
        if self.lock_reference is not None:
            ensure_nonempty(self.lock_reference, "lock_reference")
        if self.verdict is not None:
            require_instance(self.verdict, ScanVerdict, "verdict")
        if not isinstance(self.verified, bool):
            raise TypeError("verified must be a boolean")
        if self.kind is EvidenceKind.SKILL_SCAN and self.verdict is None:
            raise ValueError("scan evidence requires a verdict")
        if self.kind is not EvidenceKind.SKILL_SCAN and self.verdict is not None:
            raise ValueError("only scan evidence may carry a verdict")
        if self.kind is EvidenceKind.DEPENDENCY_CLOSURE and self.lock_reference is None:
            raise ValueError("dependency closure evidence requires lock_reference")


class EvidenceRecordReader(Protocol):
    """D02 实现：按 caller scope 和引用读取真实不可变事实记录。"""

    def load(
        self, *, scope: CallerScope, kind: EvidenceKind, reference_id: str
    ) -> EvidenceRecord | None: ...


class EvidenceVerifier(Protocol):
    """领域 transition 使用的服务端 proof 验证端口。"""

    def verify(
        self, proof: VerificationProof, *, target: EvidenceVerificationTarget
    ) -> VerifiedEvidence: ...
