"""Skill 发布实体、证据引用与发布状态机。

发布状态机固定为 draft → resolving → scanning → verified → published → deprecated。
进入 verified 只能由服务端核验后的记录引用驱动：依赖闭包、SkillScan 与签名/
provenance 各给出不可变引用与摘要，客户端不能提交布尔证据。

撤销不是本实体的状态字段：``SkillRelease`` 只保存对撤销事实索引的正交引用位，
"已撤销" 由撤销事实派生，参见 release_deletion.py。
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_optional_aware,
    ensure_positive,
    require_instance,
)

__all__ = [
    "EvidenceKind",
    "EvidenceReference",
    "PublishEvidence",
    "ReleaseState",
    "RevocationFactReference",
    "SkillRelease",
    "next_states",
]


class ReleaseState(StrEnum):
    """发布状态机的节点；顺序即推进顺序。"""

    DRAFT = "draft"
    RESOLVING = "resolving"
    SCANNING = "scanning"
    VERIFIED = "verified"
    PUBLISHED = "published"
    DEPRECATED = "deprecated"


_TRANSITIONS: dict[ReleaseState, tuple[ReleaseState, ...]] = {
    ReleaseState.DRAFT: (ReleaseState.RESOLVING,),
    ReleaseState.RESOLVING: (ReleaseState.SCANNING,),
    ReleaseState.SCANNING: (ReleaseState.VERIFIED,),
    ReleaseState.VERIFIED: (ReleaseState.PUBLISHED,),
    ReleaseState.PUBLISHED: (ReleaseState.DEPRECATED,),
    ReleaseState.DEPRECATED: (),
}

_VERIFIED_STATES = frozenset(
    {ReleaseState.VERIFIED, ReleaseState.PUBLISHED, ReleaseState.DEPRECATED}
)


def next_states(state: ReleaseState) -> tuple[ReleaseState, ...]:
    """返回给定状态允许推进到的下一批状态。"""

    require_instance(state, ReleaseState, "state")
    return _TRANSITIONS[state]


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
        """三类服务端记录引用全部存在时，证据才完整。"""

        return all(
            reference is not None
            for reference in (
                self.dependency_closure,
                self.scan_report,
                self.signature_provenance,
            )
        )

    def missing(self) -> tuple[str, ...]:
        """返回尚未提供引用与摘要的证据名称。"""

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


@dataclass(frozen=True, slots=True)
class RevocationFactReference:
    """撤销事实索引的正交引用位。

    本对象只携带索引引用与水位，不表达"是否已撤销"；撤销事实本身由独立撤销
    记录承载，release 与 version 都不携带 revoked 状态字段。
    """

    index_ref: str
    index_digest: str
    watermark: int

    def __post_init__(self) -> None:
        ensure_nonempty(self.index_ref, "index_ref")
        ensure_digest(self.index_digest, "index_digest")
        ensure_positive(self.watermark, "watermark")

    def to_mapping(self) -> dict[str, object]:
        return {
            "revocation_index_ref": self.index_ref,
            "revocation_index_digest": self.index_digest,
            "revocation_watermark": self.watermark,
        }


@dataclass(frozen=True, slots=True)
class SkillRelease:
    """发布实体：固定 root SkillVersion 与 SkillLock 引用。

    ``lock_reference`` 是对 SkillLock 的引用而非其实现；lock 的解析、闭包与
    打包由下游依赖层负责，本层只保证发布同时固定两者而不在安装时重新解析。
    """

    caller: CallerScope
    release_id: str
    skill_id: str
    version_id: str
    lock_reference: str
    state: ReleaseState
    evidence: PublishEvidence | None
    created_at: datetime
    updated_at: datetime
    published_at: datetime | None = None
    deprecated_at: datetime | None = None
    revocation_reference: RevocationFactReference | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.release_id, "release_id")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_nonempty(self.lock_reference, "lock_reference")
        require_instance(self.state, ReleaseState, "state")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.published_at, "published_at")
        ensure_optional_aware(self.deprecated_at, "deprecated_at")
        if self.revocation_reference is not None:
            require_instance(
                self.revocation_reference, RevocationFactReference, "revocation_reference"
            )
        if self.state in _VERIFIED_STATES:
            if self.evidence is None or not self.evidence.complete:
                raise ValueError("verified release states require complete server evidence")
        elif self.evidence is not None:
            raise ValueError("verified evidence is only allowed after verification")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.release_id)

    def can_advance_to(
        self, target: ReleaseState, *, evidence: PublishEvidence | None = None
    ) -> bool:
        """目标状态是否可达；verified 必须同时提供完整的服务端证据引用。"""

        if target not in next_states(self.state):
            return False
        if target is ReleaseState.VERIFIED:
            return evidence is not None and evidence.complete
        return True

    def advance(
        self,
        target: ReleaseState,
        *,
        at: datetime,
        evidence: PublishEvidence | None = None,
    ) -> SkillRelease:
        """按固定状态机推进；verified 只能通过服务端证据引用进入。"""

        ensure_aware(at, "at")
        if not self.can_advance_to(target, evidence=evidence):
            raise ValueError(f"release cannot advance from {self.state.value} to {target.value}")
        if target is ReleaseState.VERIFIED:
            return replace(self, state=target, evidence=evidence, updated_at=at)
        if target is ReleaseState.PUBLISHED:
            return replace(self, state=target, published_at=at, updated_at=at)
        if target is ReleaseState.DEPRECATED:
            return replace(self, state=target, deprecated_at=at, updated_at=at)
        return replace(self, state=target, updated_at=at)

    def to_mapping(self) -> dict[str, object]:
        revocation = (
            self.revocation_reference.to_mapping()
            if self.revocation_reference is not None
            else {
                "revocation_index_ref": None,
                "revocation_index_digest": None,
                "revocation_watermark": None,
            }
        )
        return {
            "release_id": self.release_id,
            "skill_id": self.skill_id,
            "version_id": self.version_id,
            "lock_reference": self.lock_reference,
            "state": self.state.value,
            "evidence": self.evidence.to_mapping() if self.evidence is not None else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "deprecated_at": self.deprecated_at.isoformat() if self.deprecated_at else None,
            **revocation,
        }
