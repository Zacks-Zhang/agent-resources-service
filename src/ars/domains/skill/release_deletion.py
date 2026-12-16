"""发布删除语义与撤销事实的正交派生。

删除发布先阻止新 resolve，再异步清理无引用对象；被任何 retained lock 引用的
制品不得因原 source 删除而清理。

撤销在本模块只表现为"由独立撤销事实派生"：``is_revoked`` 读取撤销事实集合，
对象本身不携带 revoked 状态字段。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ars.kernel.events.models import digest as digest_value

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_optional_aware,
    require_instance,
)
from .release_models import RevocationFactReference, SkillRelease

__all__ = [
    "DeletionPlan",
    "RevocationFact",
    "is_revoked",
    "plan_deletion",
]


@dataclass(frozen=True, slots=True)
class RevocationFact:
    """一条独立的撤销事实记录。

    撤销以独立记录承载，带 scope、单调序号与证据引用；release 与 version
    都不携带 revoked 状态字段，"已撤销" 只由这些事实派生。
    """

    scope: CallerScope
    revocation_id: str
    subject_digest: str
    reason: str
    evidence_ref: str
    recorded_at: datetime
    sequence: int

    def __post_init__(self) -> None:
        require_instance(self.scope, CallerScope, "scope")
        ensure_identifier(self.revocation_id, "revocation_id")
        ensure_digest(self.subject_digest, "subject_digest")
        ensure_nonempty(self.reason, "reason")
        ensure_nonempty(self.evidence_ref, "evidence_ref")
        ensure_aware(self.recorded_at, "recorded_at")
        if (
            isinstance(self.sequence, bool)
            or not isinstance(self.sequence, int)
            or self.sequence < 1
        ):
            raise ValueError("sequence must be a positive integer")


def is_revoked(scope: CallerScope, subject_digest: str, facts: tuple[RevocationFact, ...]) -> bool:
    """由独立撤销事实派生"已撤销"；只读取匹配 caller scope 的事实。"""

    require_instance(scope, CallerScope, "scope")
    ensure_digest(subject_digest, "subject_digest")
    return any(
        fact.scope.key == scope.key and fact.subject_digest == subject_digest for fact in facts
    )


@dataclass(frozen=True, slots=True)
class DeletionPlan:
    """删除发布的两步计划：先阻断新 resolve，再清理无引用对象。"""

    release_id: str
    blocked_at: datetime
    cleanup_candidate_digests: tuple[str, ...]
    retained_digests: tuple[str, ...]
    cleanup_scheduled_at: datetime | None = None

    def __post_init__(self) -> None:
        ensure_identifier(self.release_id, "release_id")
        ensure_aware(self.blocked_at, "blocked_at")
        ensure_optional_aware(self.cleanup_scheduled_at, "cleanup_scheduled_at")
        for digest in self.cleanup_candidate_digests + self.retained_digests:
            ensure_digest(digest, "digest")
        overlap = set(self.cleanup_candidate_digests) & set(self.retained_digests)
        if overlap:
            raise ValueError("retained artifacts must not be cleanup candidates")


def plan_deletion(
    release: SkillRelease,
    *,
    blocked_at: datetime,
    artifact_digests: tuple[str, ...],
    retained_digests: tuple[str, ...],
) -> DeletionPlan:
    """构造删除计划：被 retained lock 引用的制品不进入清理候选。"""

    require_instance(release, SkillRelease, "release")
    ensure_aware(blocked_at, "blocked_at")
    retained = set(retained_digests)
    candidates = tuple(digest for digest in artifact_digests if digest not in retained)
    return DeletionPlan(
        release_id=release.release_id,
        blocked_at=blocked_at,
        cleanup_candidate_digests=candidates,
        retained_digests=tuple(sorted(retained)),
    )


def revocation_reference(facts: tuple[RevocationFact, ...]) -> RevocationFactReference | None:
    """由撤销事实集合派生索引引用位；无事实时返回 None。"""

    if not facts:
        return None
    ordered = sorted(facts, key=lambda fact: fact.sequence)
    latest = ordered[-1]
    digest = digest_value(
        {
            "revocations": [
                {
                    "revocation_id": fact.revocation_id,
                    "sequence": fact.sequence,
                    "subject_digest": fact.subject_digest,
                }
                for fact in ordered
            ]
        }
    )
    return RevocationFactReference(
        index_ref=f"skill-revocation-index:{latest.sequence}",
        index_digest=digest,
        watermark=latest.sequence,
    )
