"""Skill 发布实体与发布状态机。

发布状态机固定为 draft → resolving → scanning → verified → published → deprecated。
任一节点未通过验证都不能进入 verified：进入 verified 需要依赖闭包已解析、
根制品扫描通过、发布证据完整三项同时成立。

撤销不是本实体的状态字段：``SkillRelease`` 只保存对撤销事实索引的正交引用位，
"已撤销" 由撤销事实派生，参见 release_deletion.py。
"""

from __future__ import annotations

from dataclasses import dataclass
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


def next_states(state: ReleaseState) -> tuple[ReleaseState, ...]:
    """返回给定状态允许推进到的下一批状态。"""

    require_instance(state, ReleaseState, "state")
    return _TRANSITIONS[state]


@dataclass(frozen=True, slots=True)
class PublishEvidence:
    """进入 verified 所需的验证证据；三项缺一不可。"""

    dependencies_resolved: bool
    scan_passed: bool
    signature_verified: bool

    def __post_init__(self) -> None:
        for name in ("dependencies_resolved", "scan_passed", "signature_verified"):
            if not isinstance(getattr(self, name), bool):
                raise TypeError(f"{name} must be a boolean")

    @property
    def complete(self) -> bool:
        """三项证据全部成立时方可进入 verified。"""

        return self.dependencies_resolved and self.scan_passed and self.signature_verified

    def missing(self) -> tuple[str, ...]:
        """返回尚未成立的证据名称，供拒绝原因使用。"""

        missing: list[str] = []
        if not self.dependencies_resolved:
            missing.append("dependencies_resolved")
        if not self.scan_passed:
            missing.append("scan_passed")
        if not self.signature_verified:
            missing.append("signature_verified")
        return tuple(missing)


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
    evidence: PublishEvidence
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
        require_instance(self.evidence, PublishEvidence, "evidence")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.published_at, "published_at")
        ensure_optional_aware(self.deprecated_at, "deprecated_at")
        if self.revocation_reference is not None:
            require_instance(
                self.revocation_reference, RevocationFactReference, "revocation_reference"
            )

    @property
    def key(self) -> tuple[str, str]:
        return (self.caller.tenant_id, self.release_id)

    def can_advance_to(self, target: ReleaseState) -> bool:
        """目标状态是否可达；verified 额外要求验证证据完整。"""

        if target not in next_states(self.state):
            return False
        return not (target is ReleaseState.VERIFIED and not self.evidence.complete)

    def to_mapping(self) -> dict[str, object]:
        return {
            "release_id": self.release_id,
            "skill_id": self.skill_id,
            "version_id": self.version_id,
            "lock_reference": self.lock_reference,
            "state": self.state.value,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "deprecated_at": self.deprecated_at.isoformat() if self.deprecated_at else None,
        }
